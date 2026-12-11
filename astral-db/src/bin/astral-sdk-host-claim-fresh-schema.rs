//! One-shot creation of a fresh SDK host claim namespace for one configured app.

use std::{env, error::Error, io, time::Duration};

use sqlx::{mysql::MySqlPoolOptions, query, query_scalar, raw_sql, Row};

const FRESH_SCHEMA: &str = include_str!("../../fresh-schema/sdk_host_claim.sql");

fn invalid_input(message: &'static str) -> Box<dyn Error> {
    Box::new(io::Error::new(io::ErrorKind::InvalidInput, message))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let database_url = env::var("ASTRAL_SDK_HOST_DATABASE_URL")
        .map_err(|_| invalid_input("ASTRAL_SDK_HOST_DATABASE_URL is required"))?;
    let app_id = env::var("ASTRAL_SDK_HOST_CLAIM_APP_ID")
        .map_err(|_| invalid_input("ASTRAL_SDK_HOST_CLAIM_APP_ID is required"))?;
    if app_id.len() > 64 || astral_sdk_contracts::identifier(&app_id).is_err() {
        return Err(invalid_input("ASTRAL_SDK_HOST_CLAIM_APP_ID is invalid"));
    }

    let pool = MySqlPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(10))
        .connect(&database_url)
        .await?;
    let mut connection = pool.acquire().await?;
    connection.close_on_drop();
    let identity = query(
        "SELECT CAST(@@server_uuid AS CHAR) AS server_uuid, \
         CAST(DATABASE() AS CHAR) AS database_name",
    )
    .fetch_one(&mut *connection)
    .await?;
    let server_uuid: String = identity.try_get("server_uuid")?;
    let database_name: Option<String> = identity.try_get("database_name")?;
    let database_name = database_name
        .filter(|name| !name.is_empty())
        .ok_or_else(|| invalid_input("the database URL must select a database"))?;
    if server_uuid.is_empty() || server_uuid.len() > 64 || database_name.len() > 64 {
        return Err(invalid_input("the connected database identity is invalid"));
    }

    let acquired: Option<i64> = query_scalar(
        "SELECT GET_LOCK(CONCAT('astral-fresh-sdk-host-claim-', \
         LEFT(SHA2(CONCAT(CAST(@@server_uuid AS CHAR), '/', DATABASE()), 256), 36)), 10)",
    )
    .fetch_one(&mut *connection)
    .await?;
    if acquired != Some(1) {
        return Err(invalid_input(
            "could not acquire the SDK host claim initialization lock",
        ));
    }

    let existing: i64 = query_scalar(
        "SELECT CAST(COUNT(*) AS SIGNED) FROM information_schema.TABLES \
         WHERE TABLE_SCHEMA=DATABASE() \
         AND LOWER(TABLE_NAME) IN ('sdk_host_claim','sdk_host_claim_control')",
    )
    .fetch_one(&mut *connection)
    .await?;
    if existing != 0 {
        return Err(invalid_input(
            "SDK host claim objects already exist; use a fresh database",
        ));
    }

    raw_sql(FRESH_SCHEMA).execute(&mut *connection).await?;
    let inserted = query(
        "INSERT INTO sdk_host_claim_control \
         (singleton_id,app_id,server_uuid,database_name,claim_count) \
         VALUES (1,?,?,?,0)",
    )
    .bind(app_id.as_bytes())
    .bind(server_uuid.as_bytes())
    .bind(database_name.as_bytes())
    .execute(&mut *connection)
    .await?;
    if inserted.rows_affected() != 1 {
        return Err(invalid_input("SDK host claim control row was not created"));
    }

    connection.close().await?;
    pool.close().await;
    eprintln!(
        "Created SDK host claim schema for app {} in database {}.",
        app_id, database_name
    );
    Ok(())
}
