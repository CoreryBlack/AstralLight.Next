//! Read the nine DarkStar relations from the distributed schema. This must
//! share a consistent snapshot with lifecycle facts and the publication head.
//! These rows alone do not prove session validity or cluster readiness.
use super::{
    scan_relations, CandidateCaptureError, CandidateRows, CaptureBudget, Meter, TableSpec,
};
use sqlx::{MySql, Transaction};

// Use DarkStar's ordered scans and exact counts. The distributed lifecycle
// distinguishes revoked from disabled in a separate lifecycle fact.
fn relations() -> [TableSpec; 9] {
    super::TABLES.map(|mut table| {
        table.sql = match table.name {
            "memory_user_card" => "SELECT LEFT(user_card_id,17) AS user_card_id, LEFT(user_id,17) AS user_id, LEFT(tenant_id,17) AS tenant_id, LEFT(CAST(CASE status WHEN 'REVOKED' THEN 'DISABLED' ELSE status END AS BINARY),16) AS status FROM memory_user_card ORDER BY user_card_id LIMIT ?",

            _ => table.sql,
        };
        table
    })
}

/// Caller owns the repeatable-read transaction and checks the cluster
/// checkpoint before installation. Never construct a grant from these rows.
pub async fn capture_relations(
    tx: &mut Transaction<'_, MySql>,
    budget: CaptureBudget,
) -> Result<CandidateRows, CandidateCaptureError> {
    let mut meter = Meter::new(budget)?;
    let (rows, _) = scan_relations(tx, &mut meter, &relations(), super::count_sql).await?;
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_database_starts_with_exact_darkstar_core() {
        let source = include_str!("../../../Docs/memory-v1/数据库结构候选.sql");
        let ddl = include_str!("../../fresh-schema/unified_authorization.sql");
        let core = ddl.split_once("ALTER TABLE ").unwrap().0;
        assert_eq!(
            core.matches("CREATE TABLE ").count(),
            super::super::TABLES.len()
        );
        for table in super::super::TABLES {
            let start = format!("CREATE TABLE {} (", table.name);
            let definition = source
                .split_once(&start)
                .unwrap()
                .1
                .split_once(") ENGINE=InnoDB;")
                .unwrap()
                .0;
            assert!(core.contains(&format!("{start}{definition}) ENGINE=InnoDB;")));
            assert!(!ddl.contains(&format!(
                "CREATE TABLE unified_auth_{} (",
                table.name.strip_prefix("memory_").unwrap()
            )));
        }
    }

    #[test]
    fn distributed_scans_cover_all_relations_with_exact_counts() {
        assert_eq!(relations().len(), 9);
        for (source, scan) in super::super::TABLES.iter().zip(relations()) {
            assert_eq!(source.name, scan.name);
            let name = source.name;
            assert!(scan.sql.contains(&format!(" FROM {name} ORDER BY ")));
            assert_eq!(scan.sql.matches('?').count(), scan.variable_fields + 1);
            assert_eq!(
                super::super::count_sql(scan.name).unwrap(),
                format!("SELECT CAST(COUNT(*) AS SIGNED) AS n FROM {name}")
            );
        }
        assert!(super::super::count_sql("unknown").is_none());
    }
}
