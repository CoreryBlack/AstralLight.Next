//! Offline SDK mapping metadata observation and separately reviewed signing.
//!
//! `--inspect` is read-only. `--sign` signs an independently reviewed exact
//! plan; it does not establish the external fences described by that plan.

use std::{io::Read, time::Duration};

use astral_db::{
    unified_sdk_mapping::{
        inspect_sdk_mapping_trigger_absence, verify_sdk_mapping_writer_privileges,
        verify_unified_sdk_mapping_schema, SdkMappingDeploymentPlan, SdkMappingDeploymentScope,
        SdkMappingSignedDeployment,
    },
    UnifiedDatabaseAuthority,
};
use astral_types::unified_authorization::AuthorizationId;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use sqlx::mysql::MySqlPoolOptions;

const MAX_INPUT: u64 = 16 * 1024;
const CHECK_TIMEOUT: Duration = Duration::from_secs(25);

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct InspectionSpec {
    run_id: AuthorizationId,
    global_registration_tenant: AuthorizationId,
    valid_for_seconds: u32,
    ddl_fence_digest: String,
    writer_topology_fence_digest: String,
    review_digest: String,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReviewablePlan {
    plan: SdkMappingDeploymentPlan,
    plan_sha256: String,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 2 || !matches!(args[0].as_str(), "--inspect" | "--sign") {
        return Err("use --inspect or --sign followed by a protected input file".into());
    }
    let bytes = read_private_file(&args[1], MAX_INPUT)?;
    match args[0].as_str() {
        "--inspect" => {
            let spec: InspectionSpec =
                serde_json::from_slice(&bytes).map_err(|_| "invalid inspection spec")?;
            if spec.run_id.as_bytes() == &[0; 16]
                || spec.global_registration_tenant.as_bytes() == &[0; 16]
                || !(1..=86_400).contains(&spec.valid_for_seconds)
            {
                return Err("invalid inspection scope".into());
            }
            let scope = SdkMappingDeploymentScope {
                run_id: spec.run_id,
                global_registration_tenant: spec.global_registration_tenant,
                valid_for_seconds: spec.valid_for_seconds,
                ddl_fence_digest: parse_digest(&spec.ddl_fence_digest)?,
                writer_topology_fence_digest: parse_digest(&spec.writer_topology_fence_digest)?,
                review_digest: parse_digest(&spec.review_digest)?,
            };
            let authority = UnifiedDatabaseAuthority::new(
                std::env::var("ASTRAL_UNIFIED_DATABASE_SERVER_ID")
                    .map_err(|_| "writer identity is required")?
                    .parse()
                    .map_err(|_| "invalid writer identity")?,
                std::env::var("ASTRAL_UNIFIED_DATABASE_NAME")
                    .map_err(|_| "database name is required")?,
            )?;
            let writer_url = std::env::var("ASTRAL_UNIFIED_DATABASE_URL")
                .map_err(|_| "writer configuration is required")?;
            let inspector_url = std::env::var("ASTRAL_UNIFIED_INSPECTOR_DATABASE_URL")
                .map_err(|_| "separate inspector configuration is required")?;
            let writer = MySqlPoolOptions::new()
                .max_connections(1)
                .acquire_timeout(Duration::from_secs(5))
                .connect(&writer_url)
                .await
                .map_err(|_| "writer is unavailable")?;
            let inspector = MySqlPoolOptions::new()
                .max_connections(1)
                .acquire_timeout(Duration::from_secs(5))
                .connect(&inspector_url)
                .await
                .map_err(|_| "inspector is unavailable")?;
            verify_unified_sdk_mapping_schema(&writer, &authority, CHECK_TIMEOUT)
                .await
                .map_err(|_| "mapping schema is not verified")?;
            let principal =
                verify_sdk_mapping_writer_privileges(&writer, &authority, CHECK_TIMEOUT)
                    .await
                    .map_err(|_| "writer grants are not verified")?;
            let observation = inspect_sdk_mapping_trigger_absence(
                &inspector,
                &authority,
                &principal,
                CHECK_TIMEOUT,
            )
            .await
            .map_err(|_| "complete trigger observation is unavailable")?;
            let plan = SdkMappingDeploymentPlan::prepare(&observation, scope)?;
            let output = ReviewablePlan {
                plan_sha256: hex::encode(plan.signature_message()?),
                plan,
            };
            println!("{}", serde_json::to_string_pretty(&output)?);
            inspector.close().await;
            writer.close().await;
        }
        "--sign" => {
            let reviewed: ReviewablePlan =
                serde_json::from_slice(&bytes).map_err(|_| "invalid reviewable plan")?;
            let digest = reviewed.plan.signature_message()?;
            let approved = std::env::var("ASTRAL_UNIFIED_SDK_PREFLIGHT_APPROVED_SHA256")
                .map_err(|_| "independently reviewed plan digest is required")?;
            if parse_digest(&approved)? != digest || parse_digest(&reviewed.plan_sha256)? != digest
            {
                return Err("reviewed plan digest does not match".into());
            }
            let key_path = std::env::var("ASTRAL_UNIFIED_SDK_PREFLIGHT_SIGNING_KEY_FILE")
                .map_err(|_| "protected deployment signing key is required")?;
            let mut key_bytes = read_private_file(&key_path, 128)?;
            let parsed_seed = std::str::from_utf8(&key_bytes)
                .ok()
                .and_then(|text| parse_digest(text.trim()).ok());
            key_bytes.fill(0);
            let mut seed = parsed_seed.ok_or("invalid deployment signing key")?;
            let key = SigningKey::from_bytes(&seed);
            seed.fill(0);
            let signed = SdkMappingSignedDeployment::sign(reviewed.plan, &key)?;
            println!("{}", serde_json::to_string_pretty(&signed)?);
        }
        _ => unreachable!("validated above"),
    }
    Ok(())
}

fn read_private_file(path: &str, max: u64) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let file = std::fs::File::open(path).map_err(|_| "protected file is unavailable")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if file.metadata()?.permissions().mode() & 0o077 != 0 {
            return Err("protected file must not be accessible to group or other users".into());
        }
    }
    let mut bytes = Vec::new();
    file.take(max + 1).read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() as u64 > max {
        return Err("protected file is empty or too large".into());
    }
    Ok(bytes)
}

fn parse_digest(value: &str) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err("invalid digest".into());
    }
    let mut digest = [0; 32];
    hex::decode_to_slice(value, &mut digest).map_err(|_| "invalid digest")?;
    if digest == [0; 32] {
        return Err("invalid digest".into());
    }
    Ok(digest)
}
