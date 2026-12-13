//! One-shot creation of a dedicated independent rollback-witness schema.
//!
//! The command only creates empty witness tables. Genesis provisioning is a
//! separate signed operation and must not be inferred from the source DB.

use std::{env, error::Error, io, str::FromStr, time::Duration};

use astral_types::unified_authorization::AuthorizationId;
use sqlx::{mysql::MySqlPoolOptions, query, query_scalar, raw_sql, Row};

use astral_db::UnifiedDatabaseAuthority;

const FRESH_SCHEMA: &str = include_str!("../../fresh-schema/unified_authorization_witness.sql");
const WITNESS_TABLES: [&str; 4] = [
    "unified_witness_head",
    "unified_witness_transition",
    "unified_witness_keyset",
    "unified_witness_key",
];

fn invalid_input(message: &'static str) -> Box<dyn Error> {
    Box::new(io::Error::new(io::ErrorKind::InvalidInput, message))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let source_server: AuthorizationId = env::var("ASTRAL_UNIFIED_DATABASE_SERVER_ID")
        .map_err(|_| invalid_input("source database server identity is required"))?
        .parse()
        .map_err(|_| invalid_input("source database server identity is invalid"))?;
    let source_database = env::var("ASTRAL_UNIFIED_DATABASE_NAME")
        .map_err(|_| invalid_input("source database name is required"))?;
    let witness_server: AuthorizationId = env::var("ASTRAL_UNIFIED_WITNESS_SERVER_ID")
        .map_err(|_| invalid_input("witness database server identity is required"))?
        .parse()
        .map_err(|_| invalid_input("witness database server identity is invalid"))?;
    let witness_database = env::var("ASTRAL_UNIFIED_WITNESS_DATABASE_NAME")
        .map_err(|_| invalid_input("witness database name is required"))?;
    let source_authority = UnifiedDatabaseAuthority::new(source_server, source_database)
        .map_err(|_| invalid_input("source database identity is invalid"))?;
    let witness_authority = UnifiedDatabaseAuthority::new(witness_server, witness_database.clone())
        .map_err(|_| invalid_input("witness database identity is invalid"))?;
    if source_authority.server_id() == witness_authority.server_id() {
        return Err(invalid_input(
            "source and witness must use different MySQL server identities",
        ));
    }

    let source_url = env::var("ASTRAL_UNIFIED_DATABASE_URL")
        .map_err(|_| invalid_input("source database URL is required"))?;
    let source_options = sqlx::mysql::MySqlConnectOptions::from_str(&source_url)
        .map_err(|_| invalid_input("source database URL is invalid"))?;
    if source_options.get_database() != Some(source_authority.database_name()) {
        return Err(invalid_input(
            "source URL must select the configured source database",
        ));
    }
    let source_pool = MySqlPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(10))
        .connect_with(source_options)
        .await?;
    let mut source_connection = source_pool.acquire().await?;
    source_connection.close_on_drop();
    let source_identity = query(
        "SELECT CAST(@@server_uuid AS CHAR) AS server_uuid, \
         CAST(DATABASE() AS CHAR) AS database_name",
    )
    .fetch_one(&mut *source_connection)
    .await?;
    let connected_source_server: String = source_identity.try_get("server_uuid")?;
    let connected_source_database: Option<String> = source_identity.try_get("database_name")?;
    if connected_source_server.parse::<AuthorizationId>().ok() != Some(source_authority.server_id())
        || connected_source_database.as_deref() != Some(source_authority.database_name())
    {
        return Err(invalid_input(
            "connected endpoint does not match the configured source identity",
        ));
    }
    source_connection.close().await?;
    source_pool.close().await;

    let database_url = env::var("ASTRAL_UNIFIED_WITNESS_DATABASE_URL")
        .map_err(|_| invalid_input("witness database URL is required"))?;
    let options = sqlx::mysql::MySqlConnectOptions::from_str(&database_url)
        .map_err(|_| invalid_input("witness database URL is invalid"))?;
    if options.get_database() != Some(witness_database.as_str()) {
        return Err(invalid_input(
            "witness URL must select the configured witness database",
        ));
    }

    let pool = MySqlPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(10))
        .connect_with(options)
        .await?;
    let mut connection = pool.acquire().await?;
    connection.close_on_drop();
    let identity = query(
        "SELECT CAST(@@server_uuid AS CHAR) AS server_uuid, \
         CAST(DATABASE() AS CHAR) AS database_name, \
         CAST(@@GLOBAL.read_only AS UNSIGNED) AS read_only, \
         CAST(@@GLOBAL.super_read_only AS UNSIGNED) AS super_read_only",
    )
    .fetch_one(&mut *connection)
    .await?;
    let connected_server: String = identity.try_get("server_uuid")?;
    let connected_database: Option<String> = identity.try_get("database_name")?;
    let read_only: u64 = identity.try_get("read_only")?;
    let super_read_only: u64 = identity.try_get("super_read_only")?;
    if connected_server.parse::<AuthorizationId>().ok() != Some(witness_server)
        || connected_database.as_deref() != Some(witness_database.as_str())
        || read_only != 0
        || super_read_only != 0
    {
        return Err(invalid_input(
            "connected endpoint does not match the writable witness identity",
        ));
    }

    let acquired: Option<i64> = query_scalar(
        "SELECT GET_LOCK(CONCAT('astral-witness-init-', \
         LEFT(SHA2(CONCAT(CAST(@@server_uuid AS CHAR), '/', DATABASE()), 256), 40)), 10)",
    )
    .fetch_one(&mut *connection)
    .await?;
    if acquired != Some(1) {
        return Err(invalid_input(
            "could not acquire the witness schema initialization lock",
        ));
    }

    let existing: i64 = query_scalar(
        "SELECT CAST(COUNT(*) AS SIGNED) FROM information_schema.TABLES \
         WHERE TABLE_SCHEMA=DATABASE()",
    )
    .fetch_one(&mut *connection)
    .await?;
    if existing != 0 {
        return Err(invalid_input(
            "witness database is not empty; use a dedicated fresh database",
        ));
    }

    raw_sql(FRESH_SCHEMA).execute(&mut *connection).await?;
    let created: i64 = query_scalar(
        "SELECT CAST(COUNT(*) AS SIGNED) FROM information_schema.TABLES \
         WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN \
         ('unified_witness_head','unified_witness_transition', \
          'unified_witness_keyset','unified_witness_key')",
    )
    .fetch_one(&mut *connection)
    .await?;
    let total: i64 = query_scalar(
        "SELECT CAST(COUNT(*) AS SIGNED) FROM information_schema.TABLES \
         WHERE TABLE_SCHEMA=DATABASE()",
    )
    .fetch_one(&mut *connection)
    .await?;
    if created != WITNESS_TABLES.len() as i64 || total != WITNESS_TABLES.len() as i64 {
        return Err(invalid_input(
            "created witness schema does not match the required table set",
        ));
    }

    let released: Option<i64> = query_scalar(
        "SELECT RELEASE_LOCK(CONCAT('astral-witness-init-', \
         LEFT(SHA2(CONCAT(CAST(@@server_uuid AS CHAR), '/', DATABASE()), 256), 40)))",
    )
    .fetch_one(&mut *connection)
    .await?;
    if released != Some(1) {
        return Err(invalid_input("witness schema lock release is unknown"));
    }
    connection.close().await?;
    pool.close().await;
    eprintln!(
        "Created the empty independent rollback-witness schema in database {}. Genesis provisioning remains a separate signed operation.",
        witness_database
    );
    Ok(())
}
