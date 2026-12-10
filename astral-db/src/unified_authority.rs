//! Necessary endpoint checks shared by unified authorization database paths.
//!
//! These checks do not establish a single-primary topology or a safe failover;
//! deployment must separately fence old writers and prove durable replication.

use astral_types::unified_authorization::AuthorizationId;
use sha2::{Digest, Sha256};
use sqlx::{MySql, Row, Transaction};

/// Expected writer identity from trusted deployment configuration. Endpoint
/// checks cannot establish a single-primary topology or safe failover.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnifiedDatabaseAuthority {
    server_id: AuthorizationId,
    database: String,
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum UnifiedAuthorityError {
    #[error("invalid unified database authority configuration")]
    InvalidRequest,
    #[error("unified database authority state is unknown")]
    Unknown,
}

impl UnifiedDatabaseAuthority {
    pub fn new(
        server_id: AuthorizationId,
        database: String,
    ) -> Result<Self, UnifiedAuthorityError> {
        if server_id.as_bytes() == &[0; 16] || !valid_database_name(&database) {
            return Err(UnifiedAuthorityError::InvalidRequest);
        }
        Ok(Self {
            server_id,
            database,
        })
    }

    /// Stable identity for binding evidence to the configured writer and
    /// schema. This identifies configuration; it does not prove topology.
    pub fn fingerprint(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"astrallight/unified-authorization/database-authority/1\0");
        hash.update(self.server_id.as_bytes());
        hash.update((self.database.len() as u64).to_be_bytes());
        hash.update(self.database.as_bytes());
        hash.finalize().into()
    }

    pub fn server_id(&self) -> AuthorizationId {
        self.server_id
    }

    pub fn database_name(&self) -> &str {
        &self.database
    }

    /// Check the selected endpoint inside the caller's transaction. This is a
    /// necessary endpoint check, not a single-writer, failover or admission proof.
    pub async fn verify_in_tx(
        &self,
        tx: &mut Transaction<'_, MySql>,
    ) -> Result<(), UnifiedAuthorityError> {
        verify_authority(tx, self.server_id, &self.database)
            .await
            .map_err(|_| UnifiedAuthorityError::Unknown)
    }
}

pub(crate) fn valid_database_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && name.chars().count() <= 64
        && !name.chars().any(char::is_control)
}

/// Read the checked writer's wall clock without inheriting a pooled MySQL
/// session's `timestamp` override. The caller must check endpoint authority.
pub(crate) async fn database_time(
    tx: &mut Transaction<'_, MySql>,
) -> Result<i64, UnifiedAuthorityError> {
    sqlx::query("SET timestamp=DEFAULT")
        .execute(&mut **tx)
        .await
        .map_err(|_| UnifiedAuthorityError::Unknown)?;
    let now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(&mut **tx)
        .await
        .map_err(|_| UnifiedAuthorityError::Unknown)?;
    (now > 0)
        .then_some(now)
        .ok_or(UnifiedAuthorityError::Unknown)
}

pub(crate) async fn verify_authority(
    tx: &mut Transaction<'_, MySql>,
    expected_server: AuthorizationId,
    expected_database: &str,
) -> Result<(), ()> {
    if expected_server.as_bytes() == &[0; 16] || !valid_database_name(expected_database) {
        return Err(());
    }
    let row = sqlx::query(
        "SELECT CAST(@@server_uuid AS CHAR) AS server_uuid, CAST(DATABASE() AS CHAR) AS database_name, \
         CAST(@@GLOBAL.read_only AS UNSIGNED) AS read_only, \
         CAST(@@GLOBAL.super_read_only AS UNSIGNED) AS super_read_only",
    )
    .fetch_one(&mut **tx)
    .await
    .map_err(|_| ())?;
    let server_uuid: String = row.try_get("server_uuid").map_err(|_| ())?;
    let database_name: Option<String> = row.try_get("database_name").map_err(|_| ())?;
    let actual: AuthorizationId = server_uuid.parse().map_err(|_| ())?;
    let read_only: u64 = row.try_get("read_only").map_err(|_| ())?;
    let super_read_only: u64 = row.try_get("super_read_only").map_err(|_| ())?;
    if actual != expected_server
        || database_name.as_deref() != Some(expected_database)
        || read_only != 0
        || super_read_only != 0
    {
        return Err(());
    }
    Ok(())
}
