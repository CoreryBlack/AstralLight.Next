//! Mapping deployment with the same combined-node startup and generation
//! protocol as login and governance. Only this run's container owns the writer.
use super::{services::Database, *};
use astral_common::unified_gateway::{
    UNIFIED_SDK_MAPPING_CHANGE_PATH, UNIFIED_SDK_MAPPING_RECONCILE_PATH,
};
use astral_db::unified_sdk_mapping::{
    inspect_sdk_mapping_trigger_absence, verify_sdk_mapping_writer_privileges,
    SdkMappingDeploymentPlan, SdkMappingDeploymentScope, SdkMappingSignedDeployment,
};
use ed25519_dalek::SigningKey;

pub(in super::super) fn register(spec: &mut UnifiedInitialSpec, rules: &mut Value) {
    for resource in [
        "sdk_application",
        "sdk_subject_mapping",
        "sdk_tenant_mapping",
    ] {
        spec.resources.push(UnifiedInitialResource {
            resource: resource.into(),
            actions: vec!["create".into(), "update".into(), "delete".into()],
        });
    }
    rules["rules"].as_array_mut().unwrap().push(json!({
        "ruleId":"map-tenant","resource":"sdk_tenant_mapping","action":"create",
        "effect":"ALLOW","ownerScope":"all",
    }));
}

pub(in super::super) struct Deployment {
    pub writer: String,
    vars: Vec<(String, String)>,
    invalid: PathBuf,
}

impl Deployment {
    pub(in super::super) async fn prepare(
        db: &Database,
        authority: &UnifiedDatabaseAuthority,
        tenant: AuthorizationId,
        tmp: &TemporaryFiles,
    ) -> Self {
        let (writer, inspector) = db.mapping_accounts().await;
        let pool = MySqlPool::connect(&writer).await.unwrap();
        let budget = Duration::from_secs(10);
        let principal = verify_sdk_mapping_writer_privileges(&pool, authority, budget)
            .await
            .unwrap();
        let inspection =
            inspect_sdk_mapping_trigger_absence(&inspector, authority, &principal, budget)
                .await
                .unwrap();
        inspector.close().await;
        pool.close().await;
        let plan = SdkMappingDeploymentPlan::prepare(
            &inspection,
            SdkMappingDeploymentScope {
                run_id: id(),
                global_registration_tenant: tenant,
                valid_for_seconds: 600,
                ddl_fence_digest: [51; 32],
                writer_topology_fence_digest: [52; 32],
                review_digest: [53; 32],
            },
        )
        .unwrap();
        let mut seed = [0; 32];
        seed[..16].copy_from_slice(Uuid::new_v4().as_bytes());
        seed[16..].copy_from_slice(Uuid::new_v4().as_bytes());
        let deployment = SigningKey::from_bytes(&seed);
        let signed = SdkMappingSignedDeployment::sign(plan, &deployment).unwrap();
        let statement = tmp.write(
            "mapping-statement.json",
            &serde_json::to_vec(&signed).unwrap(),
        );
        let mut bad = serde_json::to_value(&signed).unwrap();
        bad["signature"] = "00".repeat(64).into();
        let invalid = tmp.write("mapping-invalid.json", &serde_json::to_vec(&bad).unwrap());
        let vars = vec![
            ("ASTRAL_UNIFIED_PLATFORM_TENANT".into(), tenant.to_string()),
            ("ASTRAL_UNIFIED_SDK_MAPPING_ENABLED".into(), "true".into()),
            (
                "ASTRAL_UNIFIED_SDK_PREFLIGHT_PUBLIC_KEY".into(),
                hex::encode(deployment.verifying_key().to_bytes()),
            ),
            (
                "ASTRAL_UNIFIED_SDK_PREFLIGHT_STATEMENT".into(),
                statement.display().to_string(),
            ),
        ];
        Self {
            writer,
            vars,
            invalid,
        }
    }

    pub(in super::super) async fn configure(
        &self,
        env: &mut Vec<(String, String)>,
        tmp: &TemporaryFiles,
        addr: std::net::SocketAddr,
        redactions: Arc<Vec<String>>,
        first: bool,
    ) {
        env.extend(self.vars.clone());
        if first {
            let mut bad = env.clone();
            bad.push((
                "ASTRAL_UNIFIED_SDK_PREFLIGHT_STATEMENT".into(),
                self.invalid.display().to_string(),
            ));
            let mut invalid = spawn(tmp, "mapping-invalid", addr, &bad, redactions);
            let status = tokio::time::timeout(Duration::from_secs(30), invalid.child.wait())
                .await
                .unwrap()
                .unwrap();
            assert!(!status.success(), "forged deployment started");
            let details = invalid.diagnostics();
            assert!(
                details.contains("SDK mapping deployment evidence is not verified"),
                "{details}"
            );
            assert!(tokio::net::TcpStream::connect(addr).await.is_err());
            assert_eq!(
                std::fs::read_dir(tmp.0.join("mapping-invalid"))
                    .unwrap()
                    .count(),
                0
            );
        }
    }
}

pub(in super::super) async fn disabled(client: &reqwest::Client, base: &str, access: &str) {
    let response = client
        .post(format!("{base}{UNIFIED_SDK_MAPPING_CHANGE_PATH}"))
        .bearer_auth(access)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
}

pub(in super::super) async fn exercise(
    pool: &MySqlPool,
    tenant: AuthorizationId,
    client: &reqwest::Client,
    base: &str,
    access: &str,
    node: &Service,
) {
    let operation = id();
    let now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(pool)
        .await
        .unwrap();
    let change = json!({
        "schemaVersion":1,"operationId":operation,"expectedGeneration":0,
        "appId":"runtime_mapping_app","validUntil":now + 300,"state":"ACTIVE",
        "value":{"kind":"TENANT","externalTenantId":"external-tenant","tenantId":tenant}
    });
    for (path, expected) in [
        (
            UNIFIED_SDK_MAPPING_CHANGE_PATH,
            reqwest::StatusCode::CREATED,
        ),
        (UNIFIED_SDK_MAPPING_RECONCILE_PATH, reqwest::StatusCode::OK),
    ] {
        let response = client
            .post(format!("{base}{path}"))
            .bearer_auth(access)
            .header("x-user-id", "forged")
            .json(&change)
            .send()
            .await
            .unwrap();
        let status = response.status();
        let bytes = response.bytes().await.unwrap();
        assert_eq!(
            status,
            expected,
            "mapping route {path}, body bytes={}, {}",
            bytes.len(),
            node.diagnostics()
        );
        let result: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(result["operationId"], operation.to_string());
        assert_eq!(result["generation"], 1);
    }
    let committed: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_sdk_mapping_change WHERE operation_id=?",
    )
    .bind(operation.as_bytes().as_slice())
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(committed, 1);
    println!("MAPPING invalid_signature=rejected new_slot=0 enabled=201 reconcile=200 commits={committed}");
}
