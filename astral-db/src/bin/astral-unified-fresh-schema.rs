//! Explicit, one-shot creation of the current unified authorization schema.
//!
//! This command accepts only a database with no existing `memory_*` or `unified_auth_*`
//! objects. It creates schema structure only; it never migrates data, creates
//! an administrator, or enables service startup by itself.

use std::{env, error::Error, io, time::Duration};

use sqlx::{mysql::MySqlPoolOptions, query_scalar, raw_sql};

const FRESH_SCHEMA: &str = include_str!("../../fresh-schema/unified_authorization.sql");

fn invalid_input(message: &'static str) -> Box<dyn Error> {
    Box::new(io::Error::new(io::ErrorKind::InvalidInput, message))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let database_url = env::var("ASTRAL_UNIFIED_DATABASE_URL")
        .map_err(|_| invalid_input("ASTRAL_UNIFIED_DATABASE_URL is required"))?;
    let pool = MySqlPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(10))
        .connect(&database_url)
        .await?;

    let mut connection = pool.acquire().await?;
    connection.close_on_drop();
    let database: Option<String> = query_scalar("SELECT DATABASE()")
        .fetch_one(&mut *connection)
        .await?;
    if database.as_deref().unwrap_or_default().is_empty() {
        return Err(invalid_input("the database URL must select a database"));
    }

    let acquired: Option<i64> = query_scalar(
        "SELECT GET_LOCK(CONCAT('astral-fresh-unified-', \
         LEFT(SHA2(CONCAT(CAST(@@server_uuid AS CHAR), '/', DATABASE()), 256), 43)), 10)",
    )
    .fetch_one(&mut *connection)
    .await?;
    if acquired != Some(1) {
        return Err(invalid_input(
            "could not acquire the fresh schema initialization lock",
        ));
    }

    let existing: i64 = query_scalar(
        "SELECT CAST(COUNT(*) AS SIGNED) FROM information_schema.TABLES \
         WHERE TABLE_SCHEMA=DATABASE() AND ((LEFT(LOWER(TABLE_NAME),13)='unified_auth_' OR LEFT(LOWER(TABLE_NAME),7)='memory_') OR LOWER(TABLE_NAME) IN ('alert_rule','notification_channel','monitor_alert_history','monitor_activity_log','monitor_metric_snapshot','monitor_operation','monitor_separation'))",
    )
    .fetch_one(&mut *connection)
    .await?;
    if existing != 0 {
        return Err(invalid_input(
            "memory_* or unified_auth_* objects already exist; use a fresh database",
        ));
    }

    raw_sql(FRESH_SCHEMA).execute(&mut *connection).await?;
    raw_sql(include_str!("../../fresh-schema/monitor.sql"))
        .execute(&mut *connection)
        .await?;
    raw_sql(include_str!("../../fresh-schema/monitor_operation.sql"))
        .execute(&mut *connection)
        .await?;
    connection.close().await?;
    astral_db::validate_monitor_schema_contract(&pool).await?;
    pool.close().await;
    eprintln!(
        "Created the unified authorization schema in database {}. Governed initial data setup remains separate.",
        database.as_deref().unwrap_or_default()
    );
    Ok(())
}
