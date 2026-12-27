use super::*;
use astral_types::AUTHORIZATION_EDITION;

const TABLE: &str = "authorization_projection_manifest";
const INVALID_SEAL_ROW_SQL: &str = "SELECT EXISTS(SELECT 1 FROM authorization_projection_manifest \
    WHERE manifest_digest_version IS NULL OR manifest_digest_version <> ? OR sealed_at IS NULL \
    OR YEAR(sealed_at) NOT BETWEEN 1000 AND 9999 \
    OR MONTH(sealed_at) NOT BETWEEN 1 AND 12 OR DAY(sealed_at) NOT BETWEEN 1 AND 31 \
    OR LAST_DAY(sealed_at) IS NULL OR DAY(sealed_at) > DAY(LAST_DAY(sealed_at)) \
    OR MICROSECOND(sealed_at) <> 0)";

pub(super) async fn authorization_projection_manifest_v3_recorded(
    pool: &MySqlPool,
) -> Result<bool, MigrationError> {
    if !migration_history_table_exists(pool).await? {
        return Ok(false);
    }
    Ok(recorded_successful_versions(pool)
        .await?
        .contains(&AUTHORIZATION_PROJECTION_MANIFEST_V3_VERSION))
}

async fn validate_rows(pool: &MySqlPool) -> Result<(), MigrationError> {
    let invalid: i64 = sqlx::query_scalar(INVALID_SEAL_ROW_SQL)
        .bind(AUTHORIZATION_EDITION)
        .fetch_one(pool)
        .await
        .map_err(|error| MigrationError::Failed(format!("inspect v3 manifest seals: {error}")))?;
    if invalid != 0 {
        return Err(MigrationError::Failed(
            "authorization manifest contains unsupported digest versions or invalid UTC-second seal timestamps; refusing to infer or repair publication evidence".to_owned(),
        ));
    }
    Ok(())
}

async fn validate_exact_schema(pool: &MySqlPool) -> Result<(), MigrationError> {
    validate_schema_columns(pool, AUTHORIZATION_PROJECTION_MANIFEST_V3_COLUMN_CONTRACTS).await?;
    let base: Vec<_> = INCREMENTAL_PROJECTION_ARCHIVE_COLUMN_CONTRACTS
        .iter()
        .filter(|column| column.table == TABLE)
        .copied()
        .collect();
    let expected = incremental_projection_resolved_column_contract(TABLE, &base);
    if !schema_columns_match(pool, &expected).await? {
        return Err(MigrationError::Failed(
            "authorization manifest v3 schema has unexpected columns, order, type, nullability, or default drift".to_owned(),
        ));
    }
    validate_rows(pool).await
}

pub(super) async fn validate_manifest_v3_runtime(pool: &MySqlPool) -> Result<(), MigrationError> {
    validate_exact_schema(pool).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v3_tail_and_metadata_refuse_partial_reordered_and_recorded_missing_columns() {
        let base: Vec<_> = INCREMENTAL_PROJECTION_ARCHIVE_COLUMN_CONTRACTS
            .iter()
            .filter(|column| column.table == TABLE)
            .copied()
            .collect();
        let resolved = incremental_projection_resolved_column_contract(TABLE, &base);
        let names: Vec<_> = resolved
            .iter()
            .map(|column| column.name.to_owned())
            .collect();
        let old_count = names.len() - 2;
        let validate = |actual: &[String], recorded| {
            validate_resolved_archive_column_order(
                TABLE,
                &base,
                actual,
                Some(true),
                Some(false),
                Some(true),
                Some(recorded),
            )
        };
        assert!(validate(&names[..old_count], false).is_ok());
        assert!(validate(&names[..old_count], true).is_err());
        assert!(validate(&names[..old_count + 1], false).is_err());
        assert!(validate(&names, true).is_ok());
        let mut reordered = names.clone();
        reordered.swap(old_count, old_count + 1);
        assert!(validate(&reordered, false).is_err());
        let mut extra = names;
        extra.push("unexpected".to_owned());
        assert!(validate(&extra, false).is_err());
        for expected in AUTHORIZATION_PROJECTION_MANIFEST_V3_COLUMN_CONTRACTS {
            assert!(schema_column_contract_matches(
                expected.name,
                expected.column_type,
                "NO",
                None,
                None,
                None,
                expected
            ));
            assert!(!schema_column_contract_matches(
                expected.name,
                expected.column_type,
                "YES",
                None,
                None,
                None,
                expected
            ));
            assert!(!schema_column_contract_matches(
                expected.name,
                expected.column_type,
                "NO",
                Some("3"),
                None,
                None,
                expected
            ));
            assert!(!schema_column_contract_matches(
                expected.name,
                "VARCHAR(32)",
                "NO",
                None,
                None,
                None,
                expected
            ));
        }
    }
}
