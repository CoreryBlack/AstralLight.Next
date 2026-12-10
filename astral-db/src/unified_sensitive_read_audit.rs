//! Durable, transaction-bound records for sensitive authorized reads.
//!
//! A record describes an authorized read attempt, not successful delivery or
//! proof of policy admission. The caller must hold its source locks and run the
//! policy engine before staging it, then independently reconcile after commit.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use astral_types::unified_authorization::{
    valid_resource_action_identifiers, AuthorizationId, CandidateIdentity,
};
use sha2::{Digest, Sha256};
use sqlx::{Connection, MySql, MySqlPool, Row, Transaction};

use crate::{
    unified_authority::database_time, unified_schema_check::normalize_check,
    UnifiedDatabaseAuthority,
};

const BASE_SQL: &[u8] =
    include_bytes!("../unified-migrations/20261207000001_unified_authorization.sql");
const AUDIT_SQL: &[u8] =
    include_bytes!("../unified-migrations/20261209000008_unified_sensitive_read_audit.sql");
const MAX_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SensitiveReadAuditError {
    #[error("invalid sensitive read audit input")]
    Invalid,
    #[error("sensitive read audit record or schema conflicts")]
    Conflict,
    #[error("sensitive read audit result is unknown")]
    Unknown,
}

/// Bounded facts fixed by the caller's authenticated and authorized request.
/// Neither this input nor an eventual row is itself a policy decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SensitiveReadAuditInput {
    pub audit_id: AuthorizationId,
    pub actor: CandidateIdentity,
    pub session_id: AuthorizationId,
    pub target_id: AuthorizationId,
    pub resource: String,
    pub action: String,
    pub request_digest: [u8; 32],
    pub output_digest: [u8; 32],
}

impl SensitiveReadAuditInput {
    fn validate(&self) -> Result<(), SensitiveReadAuditError> {
        if [
            self.audit_id,
            self.actor.user_id,
            self.actor.identity_card_id,
            self.actor.user_card_id,
            self.actor.tenant_id,
            self.session_id,
            self.target_id,
        ]
        .into_iter()
        .any(|id| id.as_bytes() == &[0; 16])
            || self.resource.len() > 64
            || self.action.len() > 64
            || !valid_resource_action_identifiers(&self.resource, &self.action)
        {
            return Err(SensitiveReadAuditError::Invalid);
        }
        Ok(())
    }
}

/// Retain the exact intent when the enclosing commit outcome is unknown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SensitiveReadAuditIntent {
    pub input: SensitiveReadAuditInput,
    pub created_at: i64,
}

fn valid_timeout(timeout: Duration) -> Result<(), SensitiveReadAuditError> {
    if timeout.is_zero() || timeout > MAX_TIMEOUT {
        Err(SensitiveReadAuditError::Invalid)
    } else {
        Ok(())
    }
}

async fn markers(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
) -> Result<(), SensitiveReadAuditError> {
    use SensitiveReadAuditError as Error;
    let base = sqlx::query("SELECT server_uuid,database_name,artifact_sha256,run_state FROM unified_auth_schema_run LIMIT 2")
        .fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
    let audit = sqlx::query("SELECT run_id,server_uuid,database_name,artifact_sha256,base_artifact_sha256,approval_ref,backup_ref,recovery_ref,run_state,started_at,finished_at FROM unified_auth_sensitive_read_run LIMIT 2")
        .fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
    if base.len() != 1 || audit.len() != 1 {
        return Err(Error::Conflict);
    }
    let base_hash: [u8; 32] = Sha256::digest(BASE_SQL).into();
    let audit_hash: [u8; 32] = Sha256::digest(AUDIT_SQL).into();
    for (row, expected) in [(&base[0], base_hash), (&audit[0], audit_hash)] {
        let server: Vec<u8> = row.try_get("server_uuid").map_err(|_| Error::Unknown)?;
        let database: Vec<u8> = row.try_get("database_name").map_err(|_| Error::Unknown)?;
        let artifact: Vec<u8> = row.try_get("artifact_sha256").map_err(|_| Error::Unknown)?;
        let state: Vec<u8> = row.try_get("run_state").map_err(|_| Error::Unknown)?;
        if server != authority.server_id().to_string().as_bytes()
            || database != authority.database_name().as_bytes()
            || artifact != expected
            || state != b"APPLIED"
        {
            return Err(Error::Conflict);
        }
    }
    let row = &audit[0];
    let run: Vec<u8> = row.try_get("run_id").map_err(|_| Error::Unknown)?;
    let recorded_base: Vec<u8> = row
        .try_get("base_artifact_sha256")
        .map_err(|_| Error::Unknown)?;
    let started: i64 = row.try_get("started_at").map_err(|_| Error::Unknown)?;
    let finished: Option<i64> = row.try_get("finished_at").map_err(|_| Error::Unknown)?;
    if !(8..=64).contains(&run.len())
        || !(run[0].is_ascii_lowercase() || run[0].is_ascii_digit())
        || !run
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-".contains(b))
        || recorded_base != base_hash
        || started <= 0
        || finished.is_none_or(|at| at < started)
    {
        return Err(Error::Conflict);
    }
    for name in ["approval_ref", "backup_ref", "recovery_ref"] {
        let value: Vec<u8> = row.try_get(name).map_err(|_| Error::Unknown)?;
        if !(8..=512).contains(&value.len()) {
            return Err(Error::Conflict);
        }
    }
    Ok(())
}

async fn verify_checks(tx: &mut Transaction<'_, MySql>) -> Result<(), SensitiveReadAuditError> {
    use SensitiveReadAuditError as Error;
    let constraints = sqlx::query("SELECT CAST(t.CONSTRAINT_NAME AS CHAR) AS name,CAST(t.ENFORCED AS CHAR) AS enforced,CAST(c.CHECK_CLAUSE AS CHAR) AS clause FROM information_schema.TABLE_CONSTRAINTS t JOIN information_schema.CHECK_CONSTRAINTS c ON c.CONSTRAINT_SCHEMA=t.CONSTRAINT_SCHEMA AND c.CONSTRAINT_NAME=t.CONSTRAINT_NAME WHERE t.TABLE_SCHEMA=DATABASE() AND t.TABLE_NAME IN ('unified_auth_sensitive_read_run','unified_auth_sensitive_read_audit') AND t.CONSTRAINT_TYPE='CHECK'")
        .fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
    let mut actual = BTreeMap::new();
    for row in constraints {
        let name: String = row.try_get("name").map_err(|_| Error::Unknown)?;
        let enforced: String = row.try_get("enforced").map_err(|_| Error::Unknown)?;
        let clause: String = row.try_get("clause").map_err(|_| Error::Unknown)?;
        let normalized = normalize_check(&clause).ok_or(Error::Conflict)?;
        if enforced != "YES" || actual.insert(name, normalized).is_some() {
            return Err(Error::Conflict);
        }
    }
    let zero = "0x00000000000000000000000000000000";
    let ids = [
        "audit_id",
        "tenant_id",
        "actor_user_id",
        "actor_identity_card_id",
        "actor_user_card_id",
        "session_id",
        "target_id",
    ]
    .into_iter()
    .map(|column| format!("({column}<>{zero})"))
    .collect::<Vec<_>>()
    .join("and");
    let ids = format!("({ids})");
    let expected = [
        ("ck_unified_sensitive_read_run_state", "(((run_state='STARTED')and(finished_at is null))or((run_state='APPLIED')and(finished_at is not null)))".to_owned()),
        ("ck_unified_sensitive_read_ids", ids),
        ("ck_unified_sensitive_read_resource", "(length(resource_type)between 1 and 64)".to_owned()),
        ("ck_unified_sensitive_read_action", "(length(action_code)between 1 and 64)".to_owned()),
        ("ck_unified_sensitive_read_time", "(created_at>0)".to_owned()),
    ]
    .into_iter()
    .map(|(name, clause)| {
        (name.to_owned(), normalize_check(&clause).expect("static check"))
    })
    .collect();
    if actual != expected {
        return Err(Error::Conflict);
    }
    Ok(())
}

/// Verify necessary startup schema facts. Independent preflight must still
/// establish complete metadata visibility, DDL controls and writer fencing.
pub async fn verify_sensitive_read_schema(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    timeout: Duration,
) -> Result<(), SensitiveReadAuditError> {
    use SensitiveReadAuditError as Error;
    valid_timeout(timeout)?;
    tokio::time::timeout(timeout, async {
        let mut connection = pool.acquire().await.map_err(|_| Error::Unknown)?;
        connection.close_on_drop();
        let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
        authority.verify_in_tx(&mut tx).await.map_err(|_| Error::Unknown)?;
        markers(&mut tx, authority).await?;
        let tables = sqlx::query("SELECT CAST(TABLE_NAME AS CHAR) AS name,CAST(ENGINE AS CHAR) AS engine FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_TYPE='BASE TABLE' AND TABLE_NAME IN ('unified_auth_sensitive_read_run','unified_auth_sensitive_read_audit')")
            .fetch_all(&mut *tx).await.map_err(|_| Error::Unknown)?;
        let mut names = BTreeSet::new();
        for row in tables {
            let name: String = row.try_get("name").map_err(|_| Error::Unknown)?;
            let engine: Option<String> = row.try_get("engine").map_err(|_| Error::Unknown)?;
            if engine.as_deref() != Some("InnoDB") || !names.insert(name) {
                return Err(Error::Conflict);
            }
        }
        if names != BTreeSet::from(["unified_auth_sensitive_read_run".into(), "unified_auth_sensitive_read_audit".into()]) {
            return Err(Error::Conflict);
        }
        let rows = sqlx::query("SELECT CAST(TABLE_NAME AS CHAR) AS tbl,CAST(COLUMN_NAME AS CHAR) AS col,CAST(COLUMN_TYPE AS CHAR) AS typ,CAST(IS_NULLABLE AS CHAR) AS nullable,CAST(COLLATION_NAME AS CHAR) AS collation_name,CAST(COLUMN_DEFAULT AS CHAR) AS default_value,CAST(EXTRA AS CHAR) AS extra,CAST(GENERATION_EXPRESSION AS CHAR) AS generation_expression FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ('unified_auth_sensitive_read_run','unified_auth_sensitive_read_audit')")
            .fetch_all(&mut *tx).await.map_err(|_| Error::Unknown)?;
        let mut actual = BTreeSet::new();
        for row in rows {
            let table: String = row.try_get("tbl").map_err(|_| Error::Unknown)?;
            let column: String = row.try_get("col").map_err(|_| Error::Unknown)?;
            let typ: String = row.try_get("typ").map_err(|_| Error::Unknown)?;
            let nullable: String = row.try_get("nullable").map_err(|_| Error::Unknown)?;
            let collation: Option<String> = row.try_get("collation_name").map_err(|_| Error::Unknown)?;
            let default: Option<String> = row.try_get("default_value").map_err(|_| Error::Unknown)?;
            let extra: String = row.try_get("extra").map_err(|_| Error::Unknown)?;
            let expression: Option<String> = row.try_get("generation_expression").map_err(|_| Error::Unknown)?;
            let expected_collation = (table == "unified_auth_sensitive_read_run" && column == "run_state").then_some("ascii_bin");
            if collation.as_deref() != expected_collation || default.is_some() || !extra.is_empty() || expression.as_deref().is_some_and(|value| !value.is_empty()) {
                return Err(Error::Conflict);
            }
            if !actual.insert(format!("{table}|{column}|{typ}|{nullable}")) {
                return Err(Error::Conflict);
            }
        }
        let expected = [
            "unified_auth_sensitive_read_run|run_id|varbinary(64)|NO",
            "unified_auth_sensitive_read_run|server_uuid|varbinary(64)|NO",
            "unified_auth_sensitive_read_run|database_name|varbinary(64)|NO",
            "unified_auth_sensitive_read_run|artifact_sha256|binary(32)|NO",
            "unified_auth_sensitive_read_run|base_artifact_sha256|binary(32)|NO",
            "unified_auth_sensitive_read_run|approval_ref|varbinary(512)|NO",
            "unified_auth_sensitive_read_run|backup_ref|varbinary(512)|NO",
            "unified_auth_sensitive_read_run|recovery_ref|varbinary(512)|NO",
            "unified_auth_sensitive_read_run|run_state|varchar(16)|NO",
            "unified_auth_sensitive_read_run|started_at|bigint|NO",
            "unified_auth_sensitive_read_run|finished_at|bigint|YES",
            "unified_auth_sensitive_read_audit|audit_id|binary(16)|NO",
            "unified_auth_sensitive_read_audit|tenant_id|binary(16)|NO",
            "unified_auth_sensitive_read_audit|actor_user_id|binary(16)|NO",
            "unified_auth_sensitive_read_audit|actor_identity_card_id|binary(16)|NO",
            "unified_auth_sensitive_read_audit|actor_user_card_id|binary(16)|NO",
            "unified_auth_sensitive_read_audit|session_id|binary(16)|NO",
            "unified_auth_sensitive_read_audit|target_id|binary(16)|NO",
            "unified_auth_sensitive_read_audit|resource_type|varbinary(64)|NO",
            "unified_auth_sensitive_read_audit|action_code|varbinary(64)|NO",
            "unified_auth_sensitive_read_audit|request_sha256|binary(32)|NO",
            "unified_auth_sensitive_read_audit|output_sha256|binary(32)|NO",
            "unified_auth_sensitive_read_audit|created_at|bigint|NO",
        ].into_iter().map(str::to_owned).collect();
        if actual != expected { return Err(Error::Conflict); }
        let indexes = sqlx::query("SELECT CAST(TABLE_NAME AS CHAR) AS tbl,CAST(INDEX_NAME AS CHAR) AS idx,CAST(NON_UNIQUE AS SIGNED) AS non_unique,SEQ_IN_INDEX,CAST(COLUMN_NAME AS CHAR) AS col,SUB_PART,CAST(INDEX_TYPE AS CHAR) AS typ,CAST(IS_VISIBLE AS CHAR) AS visible FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ('unified_auth_sensitive_read_run','unified_auth_sensitive_read_audit')")
            .fetch_all(&mut *tx).await.map_err(|_| Error::Unknown)?;
        let mut observed = BTreeSet::new();
        for row in indexes {
            let table: String = row.try_get("tbl").map_err(|_| Error::Unknown)?;
            let index: String = row.try_get("idx").map_err(|_| Error::Unknown)?;
            let unique: i64 = row.try_get("non_unique").map_err(|_| Error::Unknown)?;
            let sequence: u64 = row.try_get("SEQ_IN_INDEX").map_err(|_| Error::Unknown)?;
            let column: Option<String> = row.try_get("col").map_err(|_| Error::Unknown)?;
            let prefix: Option<u64> = row.try_get("SUB_PART").map_err(|_| Error::Unknown)?;
            let typ: String = row.try_get("typ").map_err(|_| Error::Unknown)?;
            let visible: String = row.try_get("visible").map_err(|_| Error::Unknown)?;
            if prefix.is_some() || typ != "BTREE" || visible != "YES" { return Err(Error::Conflict); }
            observed.insert(format!("{table}|{index}|{unique}|{sequence}|{}", column.ok_or(Error::Conflict)?));
        }
        let expected_indexes = [
            "unified_auth_sensitive_read_run|PRIMARY|0|1|run_id",
            "unified_auth_sensitive_read_audit|PRIMARY|0|1|audit_id",
            "unified_auth_sensitive_read_audit|ix_unified_sensitive_read_tenant_time|1|1|tenant_id",
            "unified_auth_sensitive_read_audit|ix_unified_sensitive_read_tenant_time|1|2|created_at",
            "unified_auth_sensitive_read_audit|ix_unified_sensitive_read_tenant_time|1|3|audit_id",
        ].into_iter().map(str::to_owned).collect();
        if observed != expected_indexes { return Err(Error::Conflict); }
        verify_checks(&mut tx).await?;
        let triggers: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA=DATABASE() AND EVENT_OBJECT_TABLE IN ('unified_auth_sensitive_read_run','unified_auth_sensitive_read_audit')")
            .fetch_one(&mut *tx).await.map_err(|_| Error::Unknown)?;
        let foreign_keys: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM information_schema.KEY_COLUMN_USAGE WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ('unified_auth_sensitive_read_run','unified_auth_sensitive_read_audit') AND REFERENCED_TABLE_NAME IS NOT NULL")
            .fetch_one(&mut *tx).await.map_err(|_| Error::Unknown)?;
        if triggers != 0 || foreign_keys != 0 { return Err(Error::Conflict); }
        authority.verify_in_tx(&mut tx).await.map_err(|_| Error::Unknown)?;
        tx.rollback().await.map_err(|_| Error::Unknown)
    }).await.map_err(|_| Error::Unknown)?
}

async fn exact_row(
    tx: &mut Transaction<'_, MySql>,
    intent: &SensitiveReadAuditIntent,
) -> Result<(), SensitiveReadAuditError> {
    use SensitiveReadAuditError as Error;
    let row = sqlx::query("SELECT tenant_id,actor_user_id,actor_identity_card_id,actor_user_card_id,session_id,target_id,resource_type,action_code,request_sha256,output_sha256,created_at FROM unified_auth_sensitive_read_audit WHERE audit_id=?")
        .bind(intent.input.audit_id.as_bytes().as_slice())
        .fetch_optional(&mut **tx).await.map_err(|_| Error::Unknown)?.ok_or(Error::Unknown)?;
    for (column, expected) in [
        ("tenant_id", intent.input.actor.tenant_id),
        ("actor_user_id", intent.input.actor.user_id),
        (
            "actor_identity_card_id",
            intent.input.actor.identity_card_id,
        ),
        ("actor_user_card_id", intent.input.actor.user_card_id),
        ("session_id", intent.input.session_id),
        ("target_id", intent.input.target_id),
    ] {
        let value: Vec<u8> = row.try_get(column).map_err(|_| Error::Unknown)?;
        if value.as_slice() != expected.as_bytes() {
            return Err(Error::Conflict);
        }
    }
    for (column, expected) in [
        ("resource_type", intent.input.resource.as_bytes()),
        ("action_code", intent.input.action.as_bytes()),
        ("request_sha256", intent.input.request_digest.as_slice()),
        ("output_sha256", intent.input.output_digest.as_slice()),
    ] {
        let value: Vec<u8> = row.try_get(column).map_err(|_| Error::Unknown)?;
        if value != expected {
            return Err(Error::Conflict);
        }
    }
    let at: i64 = row.try_get("created_at").map_err(|_| Error::Unknown)?;
    if at != intent.created_at || at <= 0 {
        return Err(Error::Conflict);
    }
    Ok(())
}

/// Stage one audit record inside the source-locking transaction. No retry is
/// made on error, timeout or an unknown enclosing transaction outcome.
pub async fn stage_sensitive_read_audit(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    input: SensitiveReadAuditInput,
    timeout: Duration,
) -> Result<SensitiveReadAuditIntent, SensitiveReadAuditError> {
    use SensitiveReadAuditError as Error;
    valid_timeout(timeout)?;
    input.validate()?;
    tokio::time::timeout(timeout, async {
        authority.verify_in_tx(tx).await.map_err(|_| Error::Unknown)?;
        markers(tx, authority).await?;
        let created_at = database_time(tx).await.map_err(|_| Error::Unknown)?;
        sqlx::query("INSERT INTO unified_auth_sensitive_read_audit (audit_id,tenant_id,actor_user_id,actor_identity_card_id,actor_user_card_id,session_id,target_id,resource_type,action_code,request_sha256,output_sha256,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)")
            .bind(input.audit_id.as_bytes().as_slice())
            .bind(input.actor.tenant_id.as_bytes().as_slice())
            .bind(input.actor.user_id.as_bytes().as_slice())
            .bind(input.actor.identity_card_id.as_bytes().as_slice())
            .bind(input.actor.user_card_id.as_bytes().as_slice())
            .bind(input.session_id.as_bytes().as_slice())
            .bind(input.target_id.as_bytes().as_slice())
            .bind(input.resource.as_bytes())
            .bind(input.action.as_bytes())
            .bind(input.request_digest.as_slice())
            .bind(input.output_digest.as_slice())
            .bind(created_at)
            .execute(&mut **tx).await.map_err(|_| Error::Unknown)?;
        let intent = SensitiveReadAuditIntent { input, created_at };
        exact_row(tx, &intent).await?;
        let after = database_time(tx).await.map_err(|_| Error::Unknown)?;
        if after < created_at { return Err(Error::Conflict); }
        authority.verify_in_tx(tx).await.map_err(|_| Error::Unknown)?;
        Ok(intent)
    }).await.map_err(|_| Error::Unknown)?
}

/// Independently reread the exact committed audit on the checked writer.
/// An absent row, timeout or unavailable writer remains unknown.
pub async fn reconcile_sensitive_read_audit(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    intent: &SensitiveReadAuditIntent,
    timeout: Duration,
) -> Result<(), SensitiveReadAuditError> {
    use SensitiveReadAuditError as Error;
    valid_timeout(timeout)?;
    intent.input.validate()?;
    if intent.created_at <= 0 {
        return Err(Error::Invalid);
    }
    tokio::time::timeout(timeout, async {
        let mut connection = pool.acquire().await.map_err(|_| Error::Unknown)?;
        connection.close_on_drop();
        let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
        authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(|_| Error::Unknown)?;
        markers(&mut tx, authority).await?;
        exact_row(&mut tx, intent).await?;
        let now = database_time(&mut tx).await.map_err(|_| Error::Unknown)?;
        if now < intent.created_at {
            return Err(Error::Conflict);
        }
        authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(|_| Error::Unknown)?;
        tx.rollback().await.map_err(|_| Error::Unknown)
    })
    .await
    .map_err(|_| Error::Unknown)?
}

#[cfg(test)]
mod tests {
    use super::normalize_check;

    #[test]
    fn check_normalization_preserves_logic_and_literal_contents() {
        let expected = normalize_check(
            "(((`run_state` = _latin1'STARTED') and (`finished_at` is null)) or ((`run_state` = _latin1'APPLIED') and (`finished_at` is not null)))",
        );
        let same = normalize_check(
            "(((run_state='STARTED') AND (finished_at IS NULL)) OR ((run_state='APPLIED') AND (finished_at IS NOT NULL)))",
        );
        assert_eq!(expected, same);
        let mysql_metadata = normalize_check(
            r"(((`run_state` = _latin1\'STARTED\') and (`finished_at` is null)) or ((`run_state` = _latin1\'APPLIED\') and (`finished_at` is not null)))",
        );
        assert_eq!(mysql_metadata, same);
        let weakened = normalize_check(
            "(((run_state='STARTED') OR (finished_at IS NULL)) OR ((run_state='APPLIED') AND (finished_at IS NOT NULL)))",
        );
        assert_ne!(same, weakened);
        let strong = normalize_check("((a<>0x00)and(b<>0x00))").unwrap();
        let weak = normalize_check("(a<>(0x00and(b<>0x00)))").unwrap();
        assert_ne!(strong, weak);
        assert_eq!(strong.replace(['(', ')'], ""), weak.replace(['(', ')'], ""));
        assert_ne!(
            normalize_check("(run_state='STARTED')"),
            normalize_check("(run_state='started')")
        );
        assert_ne!(
            normalize_check("(kind='CREDENTIAL_REVOKE')"),
            normalize_check("(kind='CREDENTIAL_REVOKE_latin1')")
        );
        assert_ne!(
            normalize_check("(value='length(')"),
            normalize_check("(value='octet_length(')")
        );
        assert_eq!(
            normalize_check("(octet_length(name)>0)"),
            normalize_check("(length(name)>0)")
        );
        assert_ne!(
            normalize_check("(myoctet_length(name)>0)"),
            normalize_check("(mylength(name)>0)")
        );
        assert_eq!(normalize_check("(run_state='unclosed)"), None);
        assert_eq!(normalize_check("(run_state=\\x41)"), None);
        assert_eq!(
            normalize_check("((run_state='STARTED\\')or(run_state=\\'APPLIED'))"),
            None
        );
        // MySQL 8 renders embedded apostrophes with three backslashes in
        // CHECK_CLAUSE; those must not turn one literal into two comparisons.
        assert_eq!(
            normalize_check(r"(`v` = _latin1\'ALPHA\\\')or(v=\\\'BRAVO\')"),
            None
        );
    }
}
