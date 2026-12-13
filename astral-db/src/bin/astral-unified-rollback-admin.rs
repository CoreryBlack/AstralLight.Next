//! Offline provisioning and root rotation for the independent rollback witness.
//!
//! This tool never starts service writers. Genesis needs an independently
//! reviewed source checkpoint digest; root rotation requires the single-node
//! writer lease to be free and a stable operation ID for retry/reconciliation.

use std::{
    env,
    error::Error,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    num::NonZeroU64,
    str::FromStr,
    time::Duration,
};

use astral_db::{
    unified_governance_keys::{GovernanceKeyRecord, GovernanceKeySet, GovernanceKeyStatus},
    unified_rollback_roots::{RootKeySchedule, MAX_ENCODED_ROOT_SCHEDULE_BYTES},
    unified_rollback_witness::{
        IndependentRollbackWitness, MySqlSingleNodeRollbackMaintenanceFence,
        RollbackGenesisRequest, RootRotationPlan,
    },
    UnifiedDatabaseAuthority,
};
use astral_types::unified_authorization::{AuthorizationId, RollbackCheckpoint};
use ed25519_dalek::SigningKey;
use sqlx::{mysql::MySqlPoolOptions, MySqlPool};

const TIMEOUT: Duration = Duration::from_secs(10);
const MAX_PRIVATE_FILE_BYTES: u64 = 128;

struct DatabasePair {
    source_pool: MySqlPool,
    witness_pool: MySqlPool,
    source: UnifiedDatabaseAuthority,
    witness: UnifiedDatabaseAuthority,
}

impl DatabasePair {
    async fn from_env() -> Result<Self, Box<dyn Error>> {
        let source = authority_from_env(
            "ASTRAL_UNIFIED_DATABASE_SERVER_ID",
            "ASTRAL_UNIFIED_DATABASE_NAME",
        )?;
        let witness = authority_from_env(
            "ASTRAL_UNIFIED_WITNESS_SERVER_ID",
            "ASTRAL_UNIFIED_WITNESS_DATABASE_NAME",
        )?;
        if source.server_id() == witness.server_id() {
            return Err("source and witness must use different MySQL server identities".into());
        }
        let source_options =
            connect_options("ASTRAL_UNIFIED_DATABASE_URL", source.database_name())?;
        let witness_options = connect_options(
            "ASTRAL_UNIFIED_WITNESS_DATABASE_URL",
            witness.database_name(),
        )?;
        let source_pool = MySqlPoolOptions::new()
            .max_connections(4)
            .acquire_timeout(TIMEOUT)
            .connect_with(source_options)
            .await
            .map_err(|_| "source database is unavailable")?;
        let witness_pool = MySqlPoolOptions::new()
            .max_connections(4)
            .acquire_timeout(TIMEOUT)
            .connect_with(witness_options)
            .await
            .map_err(|_| "independent witness database is unavailable")?;
        Ok(Self {
            source_pool,
            witness_pool,
            source,
            witness,
        })
    }

    fn witness(
        &self,
        roots: RootKeySchedule,
    ) -> Result<IndependentRollbackWitness, Box<dyn Error>> {
        Ok(IndependentRollbackWitness::new_with_root_schedule(
            self.witness_pool.clone(),
            self.witness.clone(),
            &self.source,
            roots,
            TIMEOUT,
        )?)
    }

    async fn close(self) {
        self.source_pool.close().await;
        self.witness_pool.close().await;
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--provision-genesis") if args.len() == 5 => {
            provision_genesis(&args[1], &args[2], &args[3], &args[4]).await
        }
        Some("--prepare-rotation") if args.len() == 4 => {
            prepare_rotation(&args[1], &args[2], &args[3]).await
        }
        Some("--commit-rotation") if args.len() == 3 => commit_rotation(&args[1], &args[2]).await,
        _ => Err("use --provision-genesis <operation-id> <source-checkpoint-sha256> <governance-public-key-hex> <schedule-output-file>, --prepare-rotation <operation-id> <next-root-key-file> <schedule-output-file>, or --commit-rotation <operation-id> <prepared-schedule-file>".into()),
    }
}

async fn provision_genesis(
    operation: &str,
    source_commitment: &str,
    governance_public_key: &str,
    schedule_output_file: &str,
) -> Result<(), Box<dyn Error>> {
    let operation_id = parse_operation_id(operation)?;
    let source_commitment = parse_digest(source_commitment)?;
    let governance_public_key = parse_digest(governance_public_key)?;
    let signer = load_signer_from_env()?;
    let databases = DatabasePair::from_env().await?;
    let roots = RootKeySchedule::single_root(
        databases.source.fingerprint(),
        databases.witness.fingerprint(),
        signer.verifying_key().to_bytes(),
    )?;
    write_or_verify_private_file(schedule_output_file, &roots.encode())?;
    let witness = databases.witness(roots.clone())?;
    let governance_record = GovernanceKeyRecord::new(
        governance_public_key,
        GovernanceKeyStatus::Active {
            first: NonZeroU64::MIN,
        },
    )?;
    let keys = GovernanceKeySet::prepare(databases.source.fingerprint(), [governance_record])?;
    let checkpoint = RollbackCheckpoint {
        generation: NonZeroU64::MIN,
        source_commitment,
        keyset_commitment: *keys.commitment(),
    };
    let mut fence = MySqlSingleNodeRollbackMaintenanceFence::acquire(
        &databases.source_pool,
        databases.source.clone(),
        operation_id,
        roots.commitment_at(1),
    )
    .await?;
    let receipt = witness
        .provision_rollback_genesis(
            &databases.source_pool,
            &databases.source,
            RollbackGenesisRequest {
                checkpoint,
                keys: &keys,
                operation_id,
                signer: &signer,
            },
            &mut fence,
        )
        .await?;
    fence.release().await?;
    eprintln!(
        "Provisioned rollback genesis at generation {} for operation {}. Pin public genesis root {}; schedule file {} is ready.",
        receipt.checkpoint().generation.get(),
        hex::encode(operation_id.as_bytes()),
        hex::encode(signer.verifying_key().to_bytes()),
        schedule_output_file
    );
    databases.close().await;
    Ok(())
}

async fn prepare_rotation(
    operation: &str,
    incoming_key_file: &str,
    schedule_output_file: &str,
) -> Result<(), Box<dyn Error>> {
    let operation_id = parse_operation_id(operation)?;
    let retiring = load_signer_from_env()?;
    let incoming = load_signer(incoming_key_file)?;
    let databases = DatabasePair::from_env().await?;
    let roots = load_current_schedule(&databases)?;
    let witness = databases.witness(roots)?;
    let keyset_observation = witness.observe_current_keyset().await?;
    let keys = keyset_observation.keys();
    let plan = witness
        .prepare_root_rotation(
            &databases.source_pool,
            &databases.source,
            keys,
            operation_id,
            &retiring,
            &incoming,
        )
        .await?;
    let encoded = plan.encode_schedule();
    write_or_verify_private_file(schedule_output_file, &encoded)?;
    eprintln!(
        "Prepared dual-signed root rotation for operation {} at generation {}; schedule bytes were written to {}.",
        hex::encode(operation_id.as_bytes()),
        plan.transition().next().generation.get(),
        schedule_output_file
    );
    databases.close().await;
    Ok(())
}

async fn commit_rotation(operation: &str, schedule_file: &str) -> Result<(), Box<dyn Error>> {
    let operation_id = parse_operation_id(operation)?;
    let databases = DatabasePair::from_env().await?;
    let genesis_root = parse_digest(
        &env::var("ASTRAL_UNIFIED_ROLLBACK_GENESIS_ROOT")
            .map_err(|_| "externally pinned genesis root is required")?,
    )?;
    let encoded = read_public_file(schedule_file, MAX_ENCODED_ROOT_SCHEDULE_BYTES)?;
    let plan = RootRotationPlan::decode(
        databases.source.fingerprint(),
        databases.witness.fingerprint(),
        genesis_root,
        operation_id,
        &encoded,
    )?;
    let roots = plan.schedule().clone();
    let witness = databases.witness(roots.clone())?;
    let keys = witness
        .observe_keyset_at(&plan.transition().next().keyset_commitment)
        .await?;
    let signer = load_signer_from_env()?;
    let mut fence = MySqlSingleNodeRollbackMaintenanceFence::acquire(
        &databases.source_pool,
        databases.source.clone(),
        operation_id,
        roots.commitment_at(plan.transition().next().generation.get()),
    )
    .await?;
    let result = witness
        .commit_root_rotation(
            &databases.source_pool,
            &databases.source,
            &keys,
            &plan,
            &signer,
            &mut fence,
        )
        .await;
    let release = fence.release().await;
    let receipt = result?;
    release?;
    eprintln!(
        "Committed root rotation at generation {} for operation {}. Keep the prepared schedule as the active public schedule before restarting the single-node service.",
        receipt.checkpoint().generation.get(),
        hex::encode(operation_id.as_bytes())
    );
    databases.close().await;
    Ok(())
}

fn authority_from_env(
    server_name: &str,
    database_name: &str,
) -> Result<UnifiedDatabaseAuthority, Box<dyn Error>> {
    let server = env::var(server_name)
        .map_err(|_| format!("{server_name} is required"))?
        .parse::<AuthorizationId>()
        .map_err(|_| format!("{server_name} is invalid"))?;
    let database = env::var(database_name).map_err(|_| format!("{database_name} is required"))?;
    Ok(UnifiedDatabaseAuthority::new(server, database)?)
}

fn connect_options(
    url_name: &str,
    database_name: &str,
) -> Result<sqlx::mysql::MySqlConnectOptions, Box<dyn Error>> {
    let url = env::var(url_name).map_err(|_| format!("{url_name} is required"))?;
    let options = sqlx::mysql::MySqlConnectOptions::from_str(&url)
        .map_err(|_| format!("{url_name} is invalid"))?;
    if options.get_database() != Some(database_name) {
        return Err(format!("{url_name} must select its configured database").into());
    }
    Ok(options)
}

fn load_current_schedule(databases: &DatabasePair) -> Result<RootKeySchedule, Box<dyn Error>> {
    let genesis_root = parse_digest(
        &env::var("ASTRAL_UNIFIED_ROLLBACK_GENESIS_ROOT")
            .map_err(|_| "externally pinned genesis root is required")?,
    )?;
    let path = env::var("ASTRAL_UNIFIED_ROLLBACK_SCHEDULE_FILE")
        .map_err(|_| "externally approved root schedule file is required")?;
    let encoded = read_public_file(&path, MAX_ENCODED_ROOT_SCHEDULE_BYTES)?;
    Ok(RootKeySchedule::decode(
        databases.source.fingerprint(),
        databases.witness.fingerprint(),
        genesis_root,
        &encoded,
    )?)
}

fn load_signer_from_env() -> Result<SigningKey, Box<dyn Error>> {
    let path = env::var("ASTRAL_UNIFIED_ROLLBACK_SIGNER_FILE")
        .map_err(|_| "protected rollback signing key file is required")?;
    load_signer(&path)
}

fn load_signer(path: &str) -> Result<SigningKey, Box<dyn Error>> {
    let mut bytes = read_private_file(path, MAX_PRIVATE_FILE_BYTES)?;
    let seed = std::str::from_utf8(&bytes)
        .ok()
        .and_then(|text| parse_digest(text.trim()).ok());
    bytes.fill(0);
    let mut seed = seed.ok_or("rollback signing key file must contain a 32-byte hex seed")?;
    let signer = SigningKey::from_bytes(&seed);
    seed.fill(0);
    Ok(signer)
}

fn parse_operation_id(value: &str) -> Result<AuthorizationId, Box<dyn Error>> {
    let operation = value
        .parse::<AuthorizationId>()
        .map_err(|_| "operation ID is invalid")?;
    if operation.as_bytes() == &[0; 16] {
        return Err("operation ID is invalid".into());
    }
    Ok(operation)
}

fn parse_digest(value: &str) -> Result<[u8; 32], Box<dyn Error>> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("digest or public key must be 64 hexadecimal characters".into());
    }
    let mut result = [0; 32];
    hex::decode_to_slice(value, &mut result).map_err(|_| "digest or public key is invalid")?;
    if result == [0; 32] {
        return Err("digest or public key must not be zero".into());
    }
    Ok(result)
}

fn read_private_file(path: &str, max_bytes: u64) -> Result<Vec<u8>, Box<dyn Error>> {
    #[cfg(not(unix))]
    return Err("rollback signing keys require a platform with private-file permissions".into());

    let file = File::open(path).map_err(|_| "protected signing key file is unavailable")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if file.metadata()?.permissions().mode() & 0o077 != 0 {
            return Err("signing key file must not be accessible to group or other users".into());
        }
    }
    let mut bytes = Vec::new();
    file.take(max_bytes + 1).read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() as u64 > max_bytes {
        bytes.fill(0);
        return Err("signing key file is empty or too large".into());
    }
    Ok(bytes)
}

fn read_public_file(path: &str, max_bytes: usize) -> Result<Vec<u8>, Box<dyn Error>> {
    let file = File::open(path).map_err(|_| "rollback schedule file is unavailable")?;
    let mut bytes = Vec::new();
    file.take(max_bytes as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() > max_bytes {
        return Err("rollback schedule file is empty or too large".into());
    }
    Ok(bytes)
}

fn write_or_verify_private_file(path: &str, bytes: &[u8]) -> Result<(), Box<dyn Error>> {
    #[cfg(not(unix))]
    return Err("rollback schedule files require a platform with private-file permissions".into());

    if std::path::Path::new(path).exists() {
        return if read_private_file(path, MAX_ENCODED_ROOT_SCHEDULE_BYTES as u64)? == bytes {
            Ok(())
        } else {
            Err("schedule output already exists with different contents".into())
        };
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|_| "schedule output is unavailable")?;
    if let Err(error) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(path);
        return Err(error.into());
    }
    let parent = std::path::Path::new(path)
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    File::open(parent)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{parse_digest, parse_operation_id};

    #[test]
    fn operation_ids_and_hash_inputs_are_strictly_nonzero() {
        assert!(parse_operation_id("00000000-0000-0000-0000-000000000000").is_err());
        assert!(parse_operation_id("00000000-0000-0000-0000-000000000001").is_ok());
        assert!(parse_digest(&"00".repeat(32)).is_err());
        assert!(parse_digest(&"01".repeat(32)).is_ok());
        assert!(parse_digest("not-a-hash").is_err());
    }
}
