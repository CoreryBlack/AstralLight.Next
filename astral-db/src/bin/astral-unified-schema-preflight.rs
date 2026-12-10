//! Bounded, read-only observations of selected unified schema contracts.
//! This is not a deployment authorization or evidence of complete fencing.

use std::time::{Duration, Instant};

use astral_db::{
    unified_credential_fence_schema::verify_credential_fence_schema,
    unified_identity_creation_schema::verify_identity_creation_schema,
    unified_identity_security_schema::verify_identity_security_schema,
    unified_sdk_business_operation::UnifiedSdkBusinessOperationStore,
    unified_sdk_mapping::verify_unified_sdk_mapping_schema,
    unified_sensitive_read_audit::verify_sensitive_read_schema, UnifiedDatabaseAuthority,
};
use serde::Serialize;
use sqlx::mysql::MySqlPoolOptions;

const CHECK_TIMEOUT: Duration = Duration::from_secs(20);
const TOTAL_TIMEOUT: Duration = Duration::from_secs(90);

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Check {
    name: &'static str,
    status: &'static str,
    elapsed_ms: Option<u64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Report {
    schema_observation: &'static str,
    deployment_ready: &'static str,
    sdk_checks_requested: bool,
    pool_closed: bool,
    checks: Vec<Check>,
    total_elapsed_ms: u64,
    not_established: [&'static str; 6],
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn sdk_requested(args: &[String]) -> Result<bool, &'static str> {
    match args {
        [] => Ok(false),
        [flag] if flag == "--sdk" => Ok(true),
        _ => Err("use no arguments or --sdk"),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let sdk = sdk_requested(&std::env::args().skip(1).collect::<Vec<_>>())?;
    let authority = UnifiedDatabaseAuthority::new(
        std::env::var("ASTRAL_UNIFIED_DATABASE_SERVER_ID")
            .map_err(|_| "writer identity is required")?
            .parse()
            .map_err(|_| "invalid writer identity")?,
        std::env::var("ASTRAL_UNIFIED_DATABASE_NAME").map_err(|_| "database name is required")?,
    )
    .map_err(|_| "invalid writer configuration")?;
    let database_url = std::env::var("ASTRAL_UNIFIED_DATABASE_URL")
        .map_err(|_| "database configuration is required")?;
    let started = Instant::now();
    let pool = MySqlPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(5))
        .connect(&database_url)
        .await
        .map_err(|_| "database is unavailable")?;
    let mut checks = Vec::new();
    macro_rules! observe {
        ($name:literal, $future:expr) => {{
            let phase = Instant::now();
            let ok = $future.await.is_ok();
            checks.push(Check {
                name: $name,
                status: if ok { "MATCHED" } else { "FAILED_OR_UNKNOWN" },
                elapsed_ms: Some(elapsed_ms(phase)),
            });
        }};
    }
    let complete = tokio::time::timeout(TOTAL_TIMEOUT, async {
        observe!(
            "credential_fence_and_session_operations",
            verify_credential_fence_schema(&pool, &authority, CHECK_TIMEOUT)
        );
        observe!(
            "identity_creation",
            verify_identity_creation_schema(&pool, &authority, CHECK_TIMEOUT)
        );
        observe!(
            "identity_security_audit",
            verify_identity_security_schema(&pool, &authority, CHECK_TIMEOUT)
        );
        observe!(
            "sensitive_read_audit",
            verify_sensitive_read_schema(&pool, &authority, CHECK_TIMEOUT)
        );
        if sdk {
            observe!(
                "sdk_mapping",
                verify_unified_sdk_mapping_schema(&pool, &authority, CHECK_TIMEOUT)
            );
            observe!(
                "sdk_replay_and_business_operation",
                UnifiedSdkBusinessOperationStore::open(&pool, &authority, CHECK_TIMEOUT)
            );
        }
    })
    .await
    .is_ok();
    let closed = tokio::time::timeout(Duration::from_secs(5), pool.close())
        .await
        .is_ok();
    let mut expected = vec![
        "credential_fence_and_session_operations",
        "identity_creation",
        "identity_security_audit",
        "sensitive_read_audit",
    ];
    if sdk {
        expected.extend(["sdk_mapping", "sdk_replay_and_business_operation"]);
    }
    for name in expected {
        if !checks.iter().any(|check| check.name == name) {
            checks.push(Check {
                name,
                status: "NOT_COMPLETED",
                elapsed_ms: None,
            });
        }
    }
    let matched = complete && closed && checks.iter().all(|check| check.status == "MATCHED");
    let report = Report {
        schema_observation: if matched {
            "SELECTED_CHECKS_MATCHED"
        } else {
            "INCOMPLETE_OR_FAILED"
        },
        deployment_ready: "UNKNOWN",
        sdk_checks_requested: sdk,
        pool_closed: closed,
        checks,
        total_elapsed_ms: elapsed_ms(started),
        not_established: [
            "complete_schema_and_metadata_visibility",
            "ddl_and_all_writer_fencing",
            "single_writer_and_failover_topology",
            "node_membership_and_revocation_coverage",
            "backup_and_recovery_rehearsal",
            "business_owner_and_full_runtime_validation",
        ],
    };
    println!("{}", serde_json::to_string_pretty(&report)?);
    if !matched {
        return Err("selected schema checks did not complete successfully".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::sdk_requested;

    #[test]
    fn sdk_inspection_requires_exact_explicit_flag() {
        assert!(!sdk_requested(&[]).unwrap());
        assert!(sdk_requested(&["--sdk".into()]).unwrap());
        assert!(sdk_requested(&["--SDK".into()]).is_err());
        assert!(sdk_requested(&["--sdk".into(), "--sdk".into()]).is_err());
    }
}
