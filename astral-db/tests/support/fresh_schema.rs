//! Shared only by guarded, disposable MySQL integration tests.
//! The digest pins the input DDL. Domain verifiers still check live constraints.
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

const DDL: &str = include_str!("../../fresh-schema/unified_authorization.sql");

fn tables() -> BTreeSet<&'static str> {
    DDL.lines()
        .filter_map(|line| line.trim_start().strip_prefix("CREATE TABLE "))
        .map(|rest| rest.split_whitespace().next().unwrap())
        .collect()
}

pub(crate) async fn verify<'a>(
    conn: impl sqlx::Executor<'a, Database = sqlx::MySql>,
    server: &str,
    run: &str,
) {
    assert!(
        !run.is_empty()
            && run
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
    );
    let database = format!("astral_rehearsal_{run}");
    assert!(database.len() <= 64);
    assert_eq!(
        hex::encode(Sha256::digest(DDL.as_bytes())),
        std::env::var("ASTRAL_UNIFIED_TEST_SCHEMA_SHA256").unwrap()
    );
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT CAST(@@server_uuid AS CHAR), DATABASE(), CASE WHEN TABLE_TYPE='BASE TABLE' AND ENGINE='InnoDB' THEN CAST(TABLE_NAME AS CHAR) ELSE 'invalid' END \
         FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() \
         AND (LEFT(LOWER(TABLE_NAME),13)='unified_auth_' OR LEFT(LOWER(TABLE_NAME),7)='memory_')",
    ).fetch_all(conn).await.unwrap();
    assert!(!rows.is_empty());
    let mut live = BTreeSet::new();
    for (uuid, name, table) in &rows {
        assert_eq!(uuid, server);
        assert_eq!(name, &database);
        assert!(live.insert(table.as_str()));
    }
    assert_eq!(live, tables());
}

#[test]
fn fresh_schema_covers_the_current_namespace() {
    let names = tables();
    assert_eq!(names.len(), 76);
    assert!(names.contains("unified_auth_generation_archive"));
    assert!(!names.contains("unified_auth_effect_cut"));
    assert!(names.contains("unified_auth_replica_inventory"));
    for retired in [
        "unified_auth_partition_lease",
        "unified_auth_replica_admission",
        "unified_auth_replica_startup",
    ] {
        assert!(!names.contains(retired));
    }
    assert!(names.contains("unified_auth_gf_replacement_receipt"));
    assert!(names.iter().all(|name| (name.starts_with("unified_auth_")
        || name.starts_with("memory_"))
        && !name.ends_with("_run")));
}
