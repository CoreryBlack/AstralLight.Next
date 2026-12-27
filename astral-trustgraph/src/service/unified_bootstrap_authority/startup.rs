//! Load independently approved bootstrap pins before the service starts.

use std::{io::Read, sync::Arc, time::Duration};

use astral_common::unified_gateway::{UNIFIED_SELF_CONTEXT_PATH, UNIFIED_SELF_CONTEXT_RESOURCE};
use astral_db::{
    unified_bootstrap_manifest::{
        parse_unified_bootstrap_manifest as parse_manifest, UnifiedBootstrapManifest,
    },
    unified_snapshot::UnifiedSnapshotLimits,
    UnifiedDatabaseAuthority,
};
use sqlx::mysql::MySqlPoolOptions;

use super::{
    UnifiedBootstrapAuthorityConfig, UnifiedBootstrapSelfAuthority, UnifiedBootstrapSelfRoute,
    UnifiedSdkMappingGovernance,
};

pub(crate) fn rejoining() -> bool {
    std::env::var("ASTRAL_GENERATION_GENESIS").as_deref() == Ok("false")
}

const MAX_MANIFEST_BYTES: u64 = 2 * 1024 * 1024;

/// The route is absent by default. An enabled route requires an independently
/// pinned deployment signature, checked writer, root tenant and live plan.
pub(crate) async fn sdk_mapping_from_env(
    authority: Arc<UnifiedBootstrapSelfAuthority>,
    unified_registry: &astral_types::unified_authorization::RegistrySnapshot,
) -> anyhow::Result<Option<Arc<UnifiedSdkMappingGovernance>>> {
    if !astral_common::unified_gateway::unified_sdk_mapping_enabled_from_env()? {
        return Ok(None);
    }
    let root = authority
        .platform_tenant
        .ok_or_else(|| anyhow::anyhow!("platform tenant is required for SDK mapping"))?;
    let key = digest(
        &std::env::var("ASTRAL_UNIFIED_SDK_PREFLIGHT_PUBLIC_KEY")
            .map_err(|_| anyhow::anyhow!("SDK mapping deployment public key is required"))?,
    )?;
    let path = std::env::var_os("ASTRAL_UNIFIED_SDK_PREFLIGHT_STATEMENT")
        .ok_or_else(|| anyhow::anyhow!("SDK mapping deployment statement is required"))?;
    let max = astral_db::unified_sdk_mapping::MAX_SDK_MAPPING_DEPLOYMENT_BYTES as u64;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(|_| anyhow::anyhow!("SDK mapping deployment statement unavailable"))?
        .take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| anyhow::anyhow!("SDK mapping deployment statement unavailable"))?;
    if bytes.is_empty() || bytes.len() as u64 > max {
        return Err(anyhow::anyhow!("invalid SDK mapping deployment statement"));
    }
    let registry = astral_types::ResourceRegistry::global();
    for resource in [
        "sdk_application",
        "sdk_subject_mapping",
        "sdk_tenant_mapping",
    ] {
        for action in ["create", "update", "delete"] {
            registry.validate(resource, action)?;
            anyhow::ensure!(
                unified_registry.lookup(resource, action)
                    == astral_types::unified_authorization::RegistryLookup::Active,
                "SDK mapping resource or action is not active in the unified registry"
            );
        }
    }
    let governance = UnifiedSdkMappingGovernance::new_with_deployment(authority, root, key, &bytes)
        .await
        .map_err(|_| anyhow::anyhow!("SDK mapping deployment evidence is not verified"))?;
    Ok(Some(Arc::new(governance)))
}

impl UnifiedBootstrapSelfAuthority {
    /// A startup observation only. Every request must still recheck its pins.
    pub(crate) async fn startup_registry(
        &self,
    ) -> anyhow::Result<astral_types::unified_authorization::RegistrySnapshot> {
        if let Some((_, _, registry)) = self.sdk_writer.get() {
            return Ok(registry.clone());
        }
        astral_db::unified_candidate::read_pinned_registry_candidate(
            &self.pool,
            &self.database,
            self.registry_generation,
            self.registry_hash,
            self.limits.timeout,
        )
        .await
        .map_err(|_| anyhow::anyhow!("unified registry startup check failed"))
    }

    /// Fresh deployments need the audit owner to be available; authorization
    /// and audit writes are still checked in their owning transactions.
    pub(crate) async fn verify_runtime_schema(&self) -> anyhow::Result<()> {
        // These are independent read-only schema checks. Keep each owner's
        // transaction, server identity check and deadline. No partial success
        // is usable by the generation runtime.
        let limit = Duration::from_secs(25);
        tokio::try_join!(
            async {
                astral_db::unified_credential_fence_schema::verify_credential_fence_schema(
                    &self.pool,
                    &self.database,
                    limit,
                )
                .await
                .map_err(|_| anyhow::anyhow!("unified credential fence schema is not verified"))
            },
            async {
                astral_db::unified_identity_creation_schema::verify_identity_creation_schema(
                    &self.pool,
                    &self.database,
                    limit,
                )
                .await
                .map_err(|_| anyhow::anyhow!("unified identity schema is not verified"))
            },
            self.verify_sensitive_read_schema(),
        )?;
        Ok(())
    }

    pub(crate) async fn verify_sensitive_read_schema(&self) -> anyhow::Result<()> {
        astral_db::unified_sensitive_read_audit::verify_sensitive_read_schema(
            &self.pool,
            &self.database,
            Duration::from_secs(25),
        )
        .await
        .map_err(|_| anyhow::anyhow!("unified sensitive-read audit schema is not verified"))
    }
}

fn parse_platform_tenant(
    value: std::ffi::OsString,
) -> anyhow::Result<astral_types::unified_authorization::AuthorizationId> {
    let id: astral_types::unified_authorization::AuthorizationId = value
        .to_str()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| anyhow::anyhow!("invalid platform tenant"))?;
    anyhow::ensure!(id.as_bytes() != &[0; 16], "invalid platform tenant");
    Ok(id)
}

fn digest(value: &str) -> anyhow::Result<[u8; 32]> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(anyhow::anyhow!("invalid unified bootstrap digest"));
    }
    hex::decode(value)
        .map_err(|_| anyhow::anyhow!("invalid unified bootstrap digest"))?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid unified bootstrap digest"))
}

pub(crate) struct TrustGraphStartupComponents {
    pub authority: Arc<UnifiedBootstrapSelfAuthority>,
    pub session_fence: Option<Arc<super::session_fence_node::SessionFenceNodePins>>,
}

/// Absence of a manifest leaves the new route unregistered. Once configured,
/// incomplete input or a mismatched writer aborts startup before workers run.
/// Loaded bootstrap authority plus optional fail-closed fence components.
pub(crate) async fn from_env_with_components(
    config: &astral_common::config::AppConfig,
    require_distributed_governance: bool,
) -> anyhow::Result<Option<TrustGraphStartupComponents>> {
    let Some(path) = std::env::var_os("ASTRAL_UNIFIED_BOOTSTRAP_MANIFEST") else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(|_| anyhow::anyhow!("unified bootstrap manifest unavailable"))?
        .take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| anyhow::anyhow!("unified bootstrap manifest unavailable"))?;
    if bytes.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(anyhow::anyhow!("unified bootstrap manifest too large"));
    }
    let UnifiedBootstrapManifest {
        database,
        registry_generation,
        registry_hash,
        anchors,
    } = parse_manifest(&bytes)?;
    let gateway_secret = std::env::var("ASTRAL_UNIFIED_GATEWAY_HMAC_SECRET")
        .map_err(|_| anyhow::anyhow!("unified Gateway key unavailable"))?;
    astral_common::config::validate_gateway_hmac_secret(&gateway_secret)?;
    if gateway_secret == config.gateway.hmac_secret
        || (!config.jwt.access.secret.is_empty() && gateway_secret == config.jwt.access.secret)
        || (!config.jwt.refresh.secret.is_empty() && gateway_secret == config.jwt.refresh.secret)
    {
        return Err(anyhow::anyhow!("unified Gateway key must be independent"));
    }
    let gateway_secret = gateway_secret.into_bytes();
    let signing_seed = digest(
        &std::env::var("ASTRAL_UNIFIED_AUTHORITY_SIGNING_SEED")
            .map_err(|_| anyhow::anyhow!("unified authority key unavailable"))?,
    )?;
    let database_url = std::env::var("ASTRAL_UNIFIED_DATABASE_URL")
        .map_err(|_| anyhow::anyhow!("unified database configuration unavailable"))?;
    // The archive and explicit cold initialization share one lazy pool.
    // Neither admission nor recovery from a qualified peer opens a SQL connection.
    let pool = MySqlPoolOptions::new()
        .test_before_acquire(false)
        .max_connections(if require_distributed_governance {
            8
        } else {
            16
        })
        .acquire_timeout(Duration::from_secs(5))
        .connect_lazy(&database_url)
        .map_err(|_| anyhow::anyhow!("unified database unavailable"))?;
    if !require_distributed_governance || !rejoining() {
        let mut tx = pool
            .begin()
            .await
            .map_err(|_| anyhow::anyhow!("unified database unavailable"))?;
        database
            .verify_in_tx(&mut tx)
            .await
            .map_err(|_| anyhow::anyhow!("unified database authority mismatch"))?;
        tx.rollback()
            .await
            .map_err(|_| anyhow::anyhow!("unified database unavailable"))?;
    }
    let mut authority = UnifiedBootstrapSelfAuthority::new(
        pool,
        UnifiedBootstrapAuthorityConfig {
            database: database.clone(),
            gateway_secret,
            signing_seed,
            route: UnifiedBootstrapSelfRoute::new(
                "trustgraph".into(),
                UNIFIED_SELF_CONTEXT_PATH.into(),
                UNIFIED_SELF_CONTEXT_RESOURCE.into(),
                "read".into(),
            )?,
            registry_generation,
            registry_hash,
            anchors,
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
    authority.platform_tenant = std::env::var_os("ASTRAL_UNIFIED_PLATFORM_TENANT")
        .map(parse_platform_tenant)
        .transpose()?;
    let authority = if require_distributed_governance {
        let witness = UnifiedDatabaseAuthority::new(
            std::env::var("ASTRAL_UNIFIED_WITNESS_SERVER_ID")?
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid rollback witness server id"))?,
            std::env::var("ASTRAL_UNIFIED_WITNESS_DATABASE_NAME")?,
        )
        .map_err(|_| anyhow::anyhow!("invalid rollback witness database authority"))?;
        let genesis_root = digest(
            &std::env::var("ASTRAL_UNIFIED_ROLLBACK_GENESIS_ROOT")
                .map_err(|_| anyhow::anyhow!("rollback witness root pin unavailable"))?,
        )?;
        authority
            .with_rollback_witness_pin(&witness, genesis_root)
            .map_err(|_| anyhow::anyhow!("rollback witness pin is invalid"))?
            .require_distributed_governance()
    } else {
        authority
    };
    let fence_pins = super::session_fence_node::pins(database.fingerprint())
        .map_err(|error| anyhow::anyhow!("session fence node pins unavailable: {error}"))?;
    let components =
        super::session_fence_node::attach(authority, database.fingerprint(), fence_pins)?;
    Ok(Some(TrustGraphStartupComponents {
        authority: components.authority,
        session_fence: components.pins,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use argon2::{password_hash::SaltString, Argon2, PasswordHasher};
    use astral_db::{
        unified_initialization::{UnifiedInitialPlan, UnifiedInitialSpec},
        UnifiedDatabaseAuthority,
    };
    use astral_types::unified_authorization::AuthorizationId;
    use std::num::NonZeroU64;
    use uuid::Uuid;

    #[test]
    fn platform_tenant_requires_nonzero_canonical_id() {
        for bad in [
            "",
            "7",
            "00000000-0000-0000-0000-000000000000",
            " 00000000-0000-4000-8000-000000000001",
        ] {
            assert!(parse_platform_tenant(bad.into()).is_err());
        }
        let good = "00000000-0000-4000-8000-000000000001";
        assert_eq!(
            parse_platform_tenant(good.into()).unwrap().to_string(),
            good
        );
    }

    fn manifest() -> serde_json::Value {
        serde_json::json!({
            "database_server_id": "00000000-0000-4000-8000-000000000001",
            "database_name": "isolated_test",
            "registry_generation": 1,
            "registry_hash": "11".repeat(32),
            "anchors": [{
                "kind": "card_bindings",
                "tenant_id": "00000000-0000-4000-8000-000000000002",
                "aggregate_id": "00000000-0000-4000-8000-000000000003",
                "bootstrap_id": "00000000-0000-4000-8000-000000000004",
                "artifact_hash": "22".repeat(32),
                "approval_digest": "33".repeat(32),
                "evidence_reference": "independent-approval",
                "created_at": 100
            }]
        })
    }

    #[test]
    fn manifest_requires_complete_canonical_pins() {
        let mut value = manifest();
        let parsed = parse_manifest(&serde_json::to_vec(&value).unwrap()).unwrap();
        assert_eq!(parsed.anchors.len(), 1);
        assert_eq!(parsed.registry_generation.get(), 1);
        value["anchors"][0]["artifact_hash"] = "AA".repeat(32).into();
        assert!(parse_manifest(&serde_json::to_vec(&value).unwrap()).is_err());
        let mut value = manifest();
        value["unexpected"] = true.into();
        assert!(parse_manifest(&serde_json::to_vec(&value).unwrap()).is_err());
        let mut value = manifest();
        value["anchors"][0]["approval_digest"] = "00".repeat(32).into();
        assert!(parse_manifest(&serde_json::to_vec(&value).unwrap()).is_err());
        let mut value = manifest();
        let duplicate = value["anchors"][0].clone();
        value["anchors"].as_array_mut().unwrap().push(duplicate);
        assert!(parse_manifest(&serde_json::to_vec(&value).unwrap()).is_err());
        assert!(parse_manifest(&vec![b' '; (2 * 1024 * 1024) + 1]).is_err());
    }

    #[test]
    fn reviewed_initial_plan_manifest_is_accepted_without_changing_pins() {
        let salt = SaltString::encode_b64(Uuid::new_v4().as_bytes()).unwrap();
        let password = Uuid::new_v4().to_string();
        let verifier = Argon2::default()
            .hash_password(password.as_bytes(), &salt)
            .unwrap()
            .to_string();
        let source = serde_json::json!({
            "operationId": Uuid::new_v4(), "adminUserId": Uuid::new_v4(),
            "adminIdentityCardId": Uuid::new_v4(), "adminUserCardId": Uuid::new_v4(),
            "tenantId": Uuid::new_v4(), "confirmerUserId": Uuid::new_v4(),
            "confirmerIdentityCardId": Uuid::new_v4(), "credentialId": Uuid::new_v4(),
            "loginName": format!("test-{}", Uuid::new_v4().simple()), "passwordHash": verifier,
            "ruleSetId": Uuid::new_v4(), "bindingId": Uuid::new_v4(),
            "bindingConfirmationId": Uuid::new_v4(), "changeConfirmationId": Uuid::new_v4(),
            "ruleVersion": "v1", "ruleContent": r#"{"rules":[{"ruleId":"self","resource":"user_profile","action":"read","effect":"ALLOW"}]}"#,
            "bindingOwnerScope": "all", "bindingTenantScope": "self", "confirmedAt": 100,
            "evidenceReference": "isolated-review", "resources": [
                {"resource":"user_profile","actions":["read"]},
                {"resource":"user_card","actions":["create","read","disable","enable"]},
                {"resource":"binding","actions":["create","confirm","remove","revoke-confirmation","create-overlay-only"]},
                {"resource":"rule_set","actions":["version-publish","confirm-change","create","read","retire"]}
            ]
        });
        let authority = UnifiedDatabaseAuthority::new(
            AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes()),
            "isolated_test".into(),
        )
        .unwrap();
        let spec: UnifiedInitialSpec = serde_json::from_value(source).unwrap();
        let plan = UnifiedInitialPlan::prepare(authority.clone(), spec).unwrap();
        let parsed = parse_manifest(&serde_json::to_vec(&plan.manifest()).unwrap()).unwrap();
        assert_eq!(parsed.database.fingerprint(), authority.fingerprint());
        assert_eq!(parsed.registry_generation, NonZeroU64::MIN);
        assert_eq!(parsed.registry_hash, plan.registry_hash());
        assert_eq!(parsed.anchors, plan.anchors());
    }
}
