//! Offline CLI checks and an explicitly guarded MySQL integration test.

#[path = "support/fresh_schema.rs"]
mod fresh_schema;

use std::{fs::OpenOptions, io::Write, net::IpAddr, process::Command, str::FromStr};

use argon2::{password_hash::SaltString, Algorithm, Argon2, Params, PasswordHasher, Version};
use sqlx::{mysql::MySqlConnectOptions, mysql::MySqlPoolOptions};
use uuid::Uuid;

struct TemporarySpec(std::path::PathBuf);

impl Drop for TemporarySpec {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn fixture() -> (TemporarySpec, String) {
    let password = Uuid::new_v4().to_string();
    let salt = SaltString::encode_b64(Uuid::new_v4().as_bytes()).unwrap();
    let verifier = Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(16384, 1, 4, Some(32)).unwrap(),
    )
    .hash_password(password.as_bytes(), &salt)
    .unwrap()
    .to_string();
    let value = serde_json::json!({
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
            {"resource":"binding","actions":["create","confirm","remove","create-overlay-only","revoke-confirmation"]},
            {"resource":"rule_set","actions":["version-publish","confirm-change","create","read","retire"]},
            {"resource":"user_card","actions":["create","read","enable","disable"]}
        ]
    });
    let verifier = value["passwordHash"].as_str().unwrap().to_owned();
    let path = std::env::temp_dir().join(format!("astral-bootstrap-test-{}.json", Uuid::new_v4()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&path).unwrap();
    serde_json::to_writer(&mut file, &value).unwrap();
    file.flush().unwrap();
    (TemporarySpec(path), verifier)
}

fn command(spec: &TemporarySpec, mode: &str, server: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_astral-unified-bootstrap"));
    command
        .arg(mode)
        .arg(&spec.0)
        .env("ASTRAL_UNIFIED_DATABASE_SERVER_ID", server)
        .env("ASTRAL_UNIFIED_DATABASE_NAME", "isolated_test")
        .env_remove("ASTRAL_UNIFIED_DATABASE_URL")
        .env_remove("ASTRAL_UNIFIED_BOOTSTRAP_APPROVED_SHA256");
    command
}

#[test]
fn prepare_is_reviewable_and_apply_requires_the_exact_digest() {
    let (spec, verifier) = fixture();
    let server = Uuid::new_v4().to_string();
    let output = command(&spec, "--prepare", &server).output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let preview: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(preview["manifest"]["anchors"].as_array().unwrap().len(), 2);
    assert_eq!(preview["planSha256"].as_str().unwrap().len(), 64);
    assert!(!String::from_utf8_lossy(&output.stdout).contains(&verifier));
    assert!(!String::from_utf8_lossy(&output.stderr).contains(&verifier));

    let output = command(&spec, "--apply", &server)
        .env("ASTRAL_UNIFIED_BOOTSTRAP_APPROVED_SHA256", "00".repeat(32))
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("reviewed plan digest does not match"));
    assert!(!String::from_utf8_lossy(&output.stderr).contains(&verifier));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&spec.0, std::fs::Permissions::from_mode(0o644)).unwrap();
        let output = command(&spec, "--prepare", &server).output().unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("must not be accessible"));
    }
}

#[tokio::test]
#[ignore = "requires an explicitly guarded, empty, run-owned MySQL 8 schema"]
async fn actual_cli_initializes_guarded_empty_database() {
    assert_eq!(
        std::env::var("RUST_INTEGRATION_REQUIRED").as_deref(),
        Ok("1")
    );
    let database = std::env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap();
    let run_id = std::env::var("ASTRAL_UNIFIED_TEST_RUN_ID").unwrap();
    let server = std::env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID").unwrap();
    let schema_sha = std::env::var("ASTRAL_UNIFIED_TEST_SCHEMA_SHA256").unwrap();
    let url = std::env::var("ASTRAL_UNIFIED_TEST_DATABASE_URL").unwrap();
    assert!(database.starts_with("astral_rehearsal_") && database.len() <= 64);
    assert!(!run_id.is_empty() && run_id.len() <= 64 && schema_sha.len() == 64);
    assert!(!url.contains('?') && !url.contains('#'));
    let options = MySqlConnectOptions::from_str(&url).expect("invalid isolated database URL");
    let host = options.get_host();
    assert!(host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()));
    assert!(options.get_socket().is_none());
    assert_eq!(options.get_database(), Some(database.as_str()));
    let pool = MySqlPoolOptions::new()
        .max_connections(2)
        .connect_with(options)
        .await
        .unwrap();
    let (actual_server, actual_name, count): (String,String,i64) = sqlx::query_as(
        "SELECT CAST(@@server_uuid AS CHAR), DATABASE(), CAST(COUNT(*) AS SIGNED) FROM information_schema.tables WHERE table_schema=DATABASE()",
    ).fetch_one(&pool).await.unwrap();
    assert_eq!(actual_server, server);
    assert_eq!(actual_name, database);
    assert_eq!(database, format!("astral_rehearsal_{run_id}"));
    assert_eq!(count, 0);
    use sha2::{Digest, Sha256};
    let ddl = include_str!("../fresh-schema/unified_authorization.sql");
    assert_eq!(hex::encode(Sha256::digest(ddl.as_bytes())), schema_sha);
    let mut tx = pool.begin().await.unwrap();
    let server_id = server.parse().unwrap();
    let wrong_server = Uuid::new_v4().to_string().parse().unwrap();
    for (id, name) in [
        (wrong_server, database.clone()),
        (server_id, format!("wrong_{run_id}")),
    ] {
        let other = astral_db::UnifiedDatabaseAuthority::new(id, name).unwrap();
        assert!(other.verify_in_tx(&mut tx).await.is_err());
    }
    astral_db::UnifiedDatabaseAuthority::new(server_id, database.clone())
        .unwrap()
        .verify_in_tx(&mut tx)
        .await
        .unwrap();
    tx.rollback().await.unwrap();

    let initialize = || {
        Command::new(env!("CARGO_BIN_EXE_astral-unified-fresh-schema"))
            .env("ASTRAL_UNIFIED_DATABASE_URL", &url)
            .output()
            .unwrap()
    };
    assert!(initialize().status.success());
    fresh_schema::verify(&pool, &server, &run_id).await;
    let repeated = initialize();
    assert!(!repeated.status.success());
    assert!(String::from_utf8_lossy(&repeated.stderr).contains("objects already exist"));
    fresh_schema::verify(&pool, &server, &run_id).await;

    let (spec, verifier) = fixture();
    let prepare = command(&spec, "--prepare", &server)
        .env("ASTRAL_UNIFIED_DATABASE_NAME", &database)
        .output()
        .unwrap();
    assert!(prepare.status.success());
    let preview: serde_json::Value = serde_json::from_slice(&prepare.stdout).unwrap();
    let digest = preview["planSha256"].as_str().unwrap();
    let run = |mode: &str| {
        command(&spec, mode, &server)
            .env("ASTRAL_UNIFIED_DATABASE_NAME", &database)
            .env("ASTRAL_UNIFIED_DATABASE_URL", &url)
            .env("ASTRAL_UNIFIED_BOOTSTRAP_APPROVED_SHA256", digest)
            .output()
            .unwrap()
    };
    let applied = run("--apply");
    assert!(
        applied.status.success(),
        "{}",
        String::from_utf8_lossy(&applied.stderr)
    );
    let receipt: serde_json::Value = serde_json::from_slice(&applied.stdout).unwrap();
    assert_eq!(receipt["planSha256"], digest);
    assert_eq!(receipt["manifest"], preview["manifest"]);
    assert!(!String::from_utf8_lossy(&applied.stdout).contains(&verifier));
    assert!(!String::from_utf8_lossy(&applied.stderr).contains(&verifier));
    let reconciled = run("--reconcile");
    assert!(
        reconciled.status.success(),
        "{}",
        String::from_utf8_lossy(&reconciled.stderr)
    );
    let recovered: serde_json::Value = serde_json::from_slice(&reconciled.stdout).unwrap();
    assert_eq!(receipt, recovered);
    let counts: (i64, i64, i64) = sqlx::query_as("SELECT (SELECT COUNT(*) FROM memory_user), (SELECT COUNT(*) FROM unified_auth_publication_bootstrap), (SELECT COUNT(*) FROM unified_auth_atomic_scope_head)")
        .fetch_one(&pool).await.unwrap();
    assert_eq!(counts, (2, 2, 2));
    pool.close().await;
}
