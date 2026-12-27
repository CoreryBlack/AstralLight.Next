//! Fail-closed request-boundary check for the source marker and independent
//! MySQL witness. A successful observation is not a permit by itself; callers
//! must check both before and after servicing a request and keep reads on the
//! same authoritative source.

use std::{io::Read, str::FromStr, time::Duration};

use sqlx::{
    mysql::{MySqlConnectOptions, MySqlPoolOptions},
    MySqlPool,
};

use crate::{
    unified_rollback_roots::{RootKeySchedule, MAX_ENCODED_ROOT_SCHEDULE_BYTES},
    unified_rollback_source::{compare_rollback_observations, RollbackSourceWriter},
    unified_rollback_witness::{IndependentRollbackWitness, WitnessError},
    UnifiedDatabaseAuthority,
};

mod governance;
pub mod replica;
pub use governance::GovernanceRollback;

const ENV_WITNESS_SERVER_ID: &str = "ASTRAL_UNIFIED_WITNESS_SERVER_ID";
const ENV_WITNESS_DATABASE_NAME: &str = "ASTRAL_UNIFIED_WITNESS_DATABASE_NAME";
const ENV_WITNESS_DATABASE_URL: &str = "ASTRAL_UNIFIED_WITNESS_DATABASE_URL";
const ENV_GENESIS_ROOT: &str = "ASTRAL_UNIFIED_ROLLBACK_GENESIS_ROOT";
const ENV_ROOT_SCHEDULE_FILE: &str = "ASTRAL_UNIFIED_ROLLBACK_SCHEDULE_FILE";
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

/// A reusable request-boundary observer for a fixed source/witness pair.
pub struct UnifiedRollbackRequestGuard {
    source_pool: MySqlPool,
    source: RollbackSourceWriter,
    witness: IndependentRollbackWitness,
    roots: RootKeySchedule,
}

impl UnifiedRollbackRequestGuard {
    /// Witness a cold commitment without advancing the online rollback head.
    pub async fn archive_commitment(
        &self,
        row: &crate::generation_archive::WitnessRow<'_>,
    ) -> Result<(), crate::generation_archive::ArchiveError> {
        self.witness.archive(row).await
    }
    pub fn new(
        source_pool: MySqlPool,
        source_authority: UnifiedDatabaseAuthority,
        witness_pool: MySqlPool,
        witness_authority: UnifiedDatabaseAuthority,
        roots: RootKeySchedule,
        timeout: Duration,
    ) -> Result<Self, WitnessError> {
        let source = RollbackSourceWriter::new_with_root_schedule(
            source_authority.clone(),
            roots.clone(),
            timeout,
        )?;
        let witness = IndependentRollbackWitness::new_with_root_schedule(
            witness_pool,
            witness_authority,
            &source_authority,
            roots.clone(),
            timeout,
        )?;
        Ok(Self {
            source_pool,
            source,
            witness,
            roots,
        })
    }

    /// Load the external witness and root schedule from deployment-fixed env.
    /// The genesis public key and chain file are trust inputs, never derived
    /// from the source database being protected.
    pub async fn from_env(
        source_pool: MySqlPool,
        source_authority: UnifiedDatabaseAuthority,
    ) -> Result<Self, WitnessError> {
        let guard = Self::load(source_pool, source_authority, 4).await?;
        guard.check().await?;
        Ok(guard)
    }

    /// Validate pinned source, witness and root-schedule identities locally.
    /// This constructor cannot qualify a root. Only the archive consumer
    /// opens its connection, verifying the server identity on commit.
    pub async fn archive_from_env(
        pool: MySqlPool,
        authority: UnifiedDatabaseAuthority,
    ) -> Result<Self, WitnessError> {
        Self::load(pool, authority, 2).await
    }
    async fn load(
        source_pool: MySqlPool,
        source_authority: UnifiedDatabaseAuthority,
        witness_connections: u32,
    ) -> Result<Self, WitnessError> {
        let witness_server = std::env::var(ENV_WITNESS_SERVER_ID)
            .map_err(|_| WitnessError::Conflict)?
            .parse()
            .map_err(|_| WitnessError::Conflict)?;
        let witness_database =
            std::env::var(ENV_WITNESS_DATABASE_NAME).map_err(|_| WitnessError::Conflict)?;
        let witness_url =
            std::env::var(ENV_WITNESS_DATABASE_URL).map_err(|_| WitnessError::Conflict)?;
        let genesis_root =
            decode_hex_key(&std::env::var(ENV_GENESIS_ROOT).map_err(|_| WitnessError::Conflict)?)?;
        let schedule_path =
            std::env::var_os(ENV_ROOT_SCHEDULE_FILE).ok_or(WitnessError::Conflict)?;
        let mut schedule_bytes = Vec::new();
        std::fs::File::open(schedule_path)
            .map_err(|_| WitnessError::Conflict)?
            .take((MAX_ENCODED_ROOT_SCHEDULE_BYTES + 1) as u64)
            .read_to_end(&mut schedule_bytes)
            .map_err(|_| WitnessError::Conflict)?;
        if schedule_bytes.is_empty() || schedule_bytes.len() > MAX_ENCODED_ROOT_SCHEDULE_BYTES {
            return Err(WitnessError::Conflict);
        }

        let options =
            MySqlConnectOptions::from_str(&witness_url).map_err(|_| WitnessError::Conflict)?;
        if options.get_database() != Some(witness_database.as_str()) {
            return Err(WitnessError::Conflict);
        }
        let witness_authority = UnifiedDatabaseAuthority::new(witness_server, witness_database)
            .map_err(|_| WitnessError::Conflict)?;
        let roots = RootKeySchedule::decode(
            source_authority.fingerprint(),
            witness_authority.fingerprint(),
            genesis_root,
            &schedule_bytes,
        )?;
        let witness_pool = MySqlPoolOptions::new()
            // The first SQL exchange already fails closed on a stale connection.
            // COM_PING cannot establish authority or predict a later disconnect.
            .test_before_acquire(false)
            .max_connections(witness_connections)
            .acquire_timeout(DEFAULT_TIMEOUT)
            .connect_lazy_with(options);
        Self::new(
            source_pool,
            source_authority,
            witness_pool,
            witness_authority,
            roots,
            DEFAULT_TIMEOUT,
        )
    }

    pub(crate) fn matches_source(&self, source: &UnifiedDatabaseAuthority) -> bool {
        self.source.matches_authority(source)
    }

    pub fn matches_pins(
        &self,
        source_authority: &UnifiedDatabaseAuthority,
        witness_authority: &[u8; 32],
        genesis_root: &[u8; 32],
    ) -> bool {
        self.matches_source(source_authority)
            && self
                .source
                .matches_witness(&source_authority.fingerprint(), genesis_root)
            && self.witness.matches_pins(
                &source_authority.fingerprint(),
                witness_authority,
                genesis_root,
            )
    }

    /// Compare one repeatable-read source snapshot with the current independent
    /// head. This is an observation; request handlers must recheck after work.
    pub async fn check(&self) -> Result<(), WitnessError> {
        self.verified_head().await.map(|_| ())
    }

    /// Bracket background materialization with two independent observations.
    pub async fn verified_head(
        &self,
    ) -> Result<crate::unified_rollback_source::SourceRollbackObservation, WitnessError> {
        let source = self.read_source_head().await?;
        let witness = self.witness.observe_head().await?;
        compare_rollback_observations(&source, &witness)?;
        Ok(source)
    }

    async fn read_source_head(
        &self,
    ) -> Result<crate::unified_rollback_source::SourceRollbackObservation, WitnessError> {
        let mut tx = self
            .source_pool
            .begin()
            .await
            .map_err(|_| WitnessError::Unknown)?;
        let source = self.source.observe_in_transaction(&mut tx).await;
        let rolled_back = tx.rollback().await;
        let source = source?;
        rolled_back.map_err(|_| WitnessError::Unknown)?;
        Ok(source)
    }
}

fn decode_hex_key(value: &str) -> Result<[u8; 32], WitnessError> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(WitnessError::Conflict);
    }
    hex::decode(value)
        .map_err(|_| WitnessError::Conflict)?
        .try_into()
        .map_err(|_| WitnessError::Conflict)
}
