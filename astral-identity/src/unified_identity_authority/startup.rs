//! Load independent deployment pins and validate the writer before routing.

use std::{io::Read, sync::Arc, time::Duration};

use astral_common::{
    config::AppConfig, unified_gateway::unified_identity_creation_enabled_from_env,
};
use astral_db::{
    unified_bootstrap_manifest::parse_unified_bootstrap_manifest,
    unified_identity_creation_schema::verify_identity_creation_schema,
    unified_snapshot::UnifiedSnapshotLimits,
};
use astral_types::unified_authorization::{AuthorizationId, RegistryLookup};
use axum::Router;
use sqlx::mysql::MySqlPoolOptions;

use super::{UnifiedIdentityAuthority, UnifiedIdentityAuthorityConfig};

const MAX_MANIFEST_BYTES: u64 = 2 * 1024 * 1024;

fn public_key(value: &str) -> anyhow::Result<[u8; 32]> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(anyhow::anyhow!("invalid unified governance public key"));
    }
    hex::decode(value)
        .map_err(|_| anyhow::anyhow!("invalid unified governance public key"))?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid unified governance public key"))
}

/// Enabling the route without matching login, deployment pins or schema fails
/// startup; there is no fallback to the legacy create-user handler.
pub(crate) async fn from_env(
    config: &AppConfig,
    login_enabled: bool,
    login: Option<&crate::unified_login_http::UnifiedLoginRuntime>,
) -> anyhow::Result<Option<Router>> {
    if !unified_identity_creation_enabled_from_env()? {
        return Ok(None);
    }
    if !login_enabled {
        return Err(anyhow::anyhow!(
            "unified identity creation requires unified login"
        ));
    }
    let path = std::env::var_os("ASTRAL_UNIFIED_BOOTSTRAP_MANIFEST")
        .ok_or_else(|| anyhow::anyhow!("unified bootstrap manifest unavailable"))?;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(|_| anyhow::anyhow!("unified bootstrap manifest unavailable"))?
        .take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| anyhow::anyhow!("unified bootstrap manifest unavailable"))?;
    if bytes.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(anyhow::anyhow!("unified bootstrap manifest too large"));
    }
    let manifest = parse_unified_bootstrap_manifest(&bytes)?;
    let server: AuthorizationId = std::env::var("ASTRAL_UNIFIED_DATABASE_SERVER_ID")
        .map_err(|_| anyhow::anyhow!("unified database server identity unavailable"))?
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid unified database server identity"))?;
    let database = std::env::var("ASTRAL_UNIFIED_DATABASE_NAME")
        .map_err(|_| anyhow::anyhow!("unified database name unavailable"))?;
    if server != manifest.database.server_id() || database != manifest.database.database_name() {
        return Err(anyhow::anyhow!(
            "unified Identity writer and bootstrap pins differ"
        ));
    }
    let gateway_secret = std::env::var("ASTRAL_UNIFIED_GATEWAY_HMAC_SECRET")
        .map_err(|_| anyhow::anyhow!("unified Gateway key unavailable"))?;
    astral_common::config::validate_gateway_hmac_secret(&gateway_secret)?;
    if gateway_secret == config.gateway.hmac_secret
        || (!config.jwt.access.secret.is_empty() && gateway_secret == config.jwt.access.secret)
        || (!config.jwt.refresh.secret.is_empty() && gateway_secret == config.jwt.refresh.secret)
    {
        return Err(anyhow::anyhow!("unified Gateway key must be independent"));
    }
    let governance_public_key = public_key(
        &std::env::var("ASTRAL_UNIFIED_GOVERNANCE_PUBLIC_KEY")
            .map_err(|_| anyhow::anyhow!("unified governance public key unavailable"))?,
    )?;
    let database_url = std::env::var("ASTRAL_UNIFIED_DATABASE_URL")
        .map_err(|_| anyhow::anyhow!("unified database configuration unavailable"))?;
    let pool = MySqlPoolOptions::new()
        .max_connections(16)
        .acquire_timeout(Duration::from_secs(5))
        .connect_lazy(&database_url)
        .map_err(|_| anyhow::anyhow!("unified database unavailable"))?;
    astral_types::ResourceRegistry::global().validate("identity_users", "create")?;
    if login.is_none() || std::env::var("ASTRAL_GENERATION_GENESIS").as_deref() != Ok("false") {
        let limit = Duration::from_secs(15);
        let ((), registry) = tokio::try_join!(
            async {
                verify_identity_creation_schema(&pool, &manifest.database, limit)
                    .await
                    .map_err(|_| anyhow::anyhow!("unified Identity schema is not verified"))
            },
            async {
                astral_db::unified_candidate::read_pinned_registry_candidate(
                    &pool,
                    &manifest.database,
                    manifest.registry_generation,
                    manifest.registry_hash,
                    limit,
                )
                .await
                .map_err(|_| anyhow::anyhow!("unified Identity registry is not verified"))
            }
        )?;
        anyhow::ensure!(
            registry.lookup("identity_users", "create") == RegistryLookup::Active,
            "identity creation resource is not active in the unified registry"
        );
    }
    let mut authority = UnifiedIdentityAuthority::new(
        pool,
        UnifiedIdentityAuthorityConfig {
            manifest,
            governance_public_key,
            gateway_secret: gateway_secret.into_bytes(),
            limits: UnifiedSnapshotLimits {
                max_bindings: 64,
                max_scopes: 64,
                max_revisions: 64,
                max_events: 64,
                max_batches: 64,
                max_batch_items: 64,
                timeout: astral_common::unified_runtime::unified_authority_timeout()?,
            },
            max_gateway_skew_ms: 30_000,
        },
    )?;
    if let Some(login) = login {
        authority = authority.with_security_writer(
            login.service.clone(),
            login.session_barrier.clone(),
            config.region_id.clone(),
        );
    }
    let owner = Arc::new(authority);
    Ok(Some(
        owner
            .clone()
            .identity_creation_router()
            .merge(owner.security_router()),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::{mysql::MySqlConnectOptions, Connection};
    use std::{net::IpAddr, str::FromStr};

    #[test]
    fn governance_public_key_must_use_exact_lowercase_hex() {
        assert_eq!(public_key(&"12".repeat(32)).unwrap(), [0x12; 32]);
        assert!(public_key(&"AB".repeat(32)).is_err());
        assert!(public_key(&"12".repeat(31)).is_err());
        assert!(public_key(&"xx".repeat(32)).is_err());
    }

    #[tokio::test]
    #[ignore = "requires a guarded, run-owned MySQL 8 schema and isolated child environment"]
    async fn isolated_creation_startup() {
        assert_eq!(
            std::env::var("RUST_INTEGRATION_REQUIRED").as_deref(),
            Ok("1")
        );
        let database = std::env::var("ASTRAL_UNIFIED_DATABASE_NAME").unwrap();
        let run_id = std::env::var("ASTRAL_UNIFIED_TEST_RUN_ID").unwrap();
        assert!(database.starts_with("astral_rehearsal_") && database.len() <= 64);
        let url = std::env::var("ASTRAL_UNIFIED_DATABASE_URL").unwrap();
        assert!(!url.contains('?') && !url.contains('#'));
        let options = MySqlConnectOptions::from_str(&url).unwrap();
        let host = options.get_host();
        assert!(host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()));
        assert!(options.get_socket().is_none());
        assert_eq!(options.get_database(), Some(database.as_str()));
        let mut connection = sqlx::MySqlConnection::connect_with(&options).await.unwrap();
        let server = std::env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID").unwrap();
        crate::fresh_schema::verify(&mut connection, &server, &run_id).await;
        connection.close().await.unwrap();
        let config = AppConfig::default();
        match std::env::var("ASTRAL_UNIFIED_TEST_STARTUP_CASE")
            .unwrap()
            .as_str()
        {
            "ready" => assert!(from_env(&config, true, None).await.unwrap().is_some()),
            "schema_mismatch" => assert!(from_env(&config, true, None).await.is_err()),
            "login_disabled" => assert!(from_env(&config, false, None).await.is_err()),
            "disabled" => assert!(from_env(&config, true, None).await.unwrap().is_none()),
            _ => panic!("unexpected isolated startup case"),
        }
    }
}
