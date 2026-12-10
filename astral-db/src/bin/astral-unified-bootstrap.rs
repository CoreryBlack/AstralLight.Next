//! Explicit offline preparation, application and reconciliation of initial facts.

use std::{io::Read, time::Duration};

use astral_db::{
    unified_initialization::{
        apply_unified_initialization, reconcile_unified_initialization, UnifiedInitialPlan,
        UnifiedInitialSpec,
    },
    UnifiedDatabaseAuthority,
};
use sqlx::mysql::MySqlPoolOptions;

const MAX_SPEC_BYTES: u64 = 1024 * 1024;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 2 || !matches!(args[0].as_str(), "--prepare" | "--apply" | "--reconcile") {
        return Err(
            "use --prepare, --apply or --reconcile followed by a protected spec file".into(),
        );
    }
    let server = std::env::var("ASTRAL_UNIFIED_DATABASE_SERVER_ID")
        .map_err(|_| "writer identity is required")?
        .parse()
        .map_err(|_| "invalid writer identity")?;
    let database =
        std::env::var("ASTRAL_UNIFIED_DATABASE_NAME").map_err(|_| "database name is required")?;
    let authority = UnifiedDatabaseAuthority::new(server, database)?;
    let file = std::fs::File::open(&args[1]).map_err(|_| "spec file is unavailable")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let permissions = file
            .metadata()
            .map_err(|_| "spec file is unavailable")?
            .permissions()
            .mode();
        if permissions & 0o077 != 0 {
            return Err("spec file must not be accessible to group or other users".into());
        }
    }
    let mut bytes = Vec::new();
    file.take(MAX_SPEC_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "spec file is unavailable")?;
    if bytes.len() as u64 > MAX_SPEC_BYTES {
        return Err("spec file is too large".into());
    }
    let decoded: Result<UnifiedInitialSpec, _> = serde_json::from_slice(&bytes);
    // Drop the raw input as soon as it has been decoded. The parsed verifier
    // remains private to the plan and is never included in preview or logs.
    bytes.fill(0);
    let spec = decoded.map_err(|_| "invalid initialization spec")?;
    let plan = UnifiedInitialPlan::prepare(authority, spec)?;
    if args[0] == "--prepare" {
        println!("{}", serde_json::to_string_pretty(&plan.preview())?);
        return Ok(());
    }
    let approved = std::env::var("ASTRAL_UNIFIED_BOOTSTRAP_APPROVED_SHA256")
        .map_err(|_| "independently reviewed plan digest is required")?;
    if approved.len() != 64
        || !approved
            .bytes()
            .all(|value| value.is_ascii_digit() || (b'a'..=b'f').contains(&value))
    {
        return Err("invalid reviewed plan digest".into());
    }
    let mut digest = [0; 32];
    hex::decode_to_slice(&approved, &mut digest).map_err(|_| "invalid reviewed plan digest")?;
    if digest != plan.digest() {
        return Err("reviewed plan digest does not match the spec".into());
    }
    let url = std::env::var("ASTRAL_UNIFIED_DATABASE_URL")
        .map_err(|_| "database configuration is required")?;
    let pool = MySqlPoolOptions::new()
        .max_connections(4)
        .acquire_timeout(Duration::from_secs(5))
        .connect(&url)
        .await
        .map_err(|_| "database is unavailable")?;
    let receipt = match args[0].as_str() {
        "--apply" => {
            apply_unified_initialization(&pool, &plan, &digest, Duration::from_secs(90)).await
        }
        "--reconcile" => {
            reconcile_unified_initialization(&pool, &plan, &digest, Duration::from_secs(90)).await
        }
        _ => unreachable!("validated above"),
    }?;
    let output = serde_json::json!({
        "operationId": receipt.operation_id(),
        "planSha256": hex::encode(receipt.plan_digest()),
        "manifest": plan.manifest(),
    });
    println!("{}", serde_json::to_string_pretty(&output)?);
    pool.close().await;
    Ok(())
}
