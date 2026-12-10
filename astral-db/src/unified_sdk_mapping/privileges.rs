//! Necessary least-privilege checks for the SDK mapping writer connection.
//!
//! Grant inspection cannot prove single-writer topology, other principals'
//! privileges, or complete trigger visibility. A separately trusted metadata
//! and DDL preflight remains mandatory before enabling the production route.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

use futures_util::TryStreamExt;
use sha2::{Digest, Sha256};
use sqlx::{Connection, MySql, MySqlPool, Row, Transaction};

use crate::UnifiedDatabaseAuthority;

const MAX_GRANTS: usize = 512;
const MAX_GRANT_BYTES: usize = 8 * 1024;
const HISTORY: &str = "unified_auth_sdk_mapping_history";
const CHANGE: &str = "unified_auth_sdk_mapping_change";
const APPEND_ONLY: [&str; 5] = [
    HISTORY,
    CHANGE,
    "unified_auth_deny_audit",
    "unified_auth_governance_audit",
    "unified_auth_identity_security_audit",
];
const SOURCES: [&str; 3] = [
    "unified_auth_sdk_mapping_application",
    "unified_auth_sdk_mapping_subject",
    "unified_auth_sdk_mapping_tenant",
];
const MARKERS: [&str; 3] = [
    "unified_auth_schema_run",
    "unified_auth_sdk_mapping_schema_run",
    "unified_auth_sdk_mapping_history_run",
];

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum SdkMappingPrivilegeError {
    #[error("invalid SDK mapping privilege-check configuration")]
    Invalid,
    #[error("SDK mapping writer grants are too broad or incomplete")]
    Mismatch,
    #[error("SDK mapping writer grants cannot be verified")]
    Unknown,
}

/// Account, exact grant set and writer fingerprint; not external DDL proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SdkMappingWriterPrincipal {
    fingerprint: [u8; 32],
    account_fingerprint: [u8; 32],
    authority_fingerprint: [u8; 32],
}

impl SdkMappingWriterPrincipal {
    pub fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }
}

#[cfg(test)]
pub(super) fn test_principal(fingerprint: [u8; 32]) -> SdkMappingWriterPrincipal {
    SdkMappingWriterPrincipal {
        fingerprint,
        account_fingerprint: [91; 32],
        authority_fingerprint: [92; 32],
    }
}

pub(super) fn account_fingerprint(authority: &UnifiedDatabaseAuthority, account: &str) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-sdk/database-account/1\0");
    hash.update(authority.fingerprint());
    hash.update((account.len() as u64).to_be_bytes());
    hash.update(account.as_bytes());
    hash.finalize().into()
}

impl SdkMappingWriterPrincipal {
    pub(super) fn account_fingerprint(&self) -> [u8; 32] {
        self.account_fingerprint
    }

    pub(super) fn authority_fingerprint(&self) -> [u8; 32] {
        self.authority_fingerprint
    }
}

/// Check a pool connection. The result must be checked again on each actual
/// writing connection; a pooled connection may authenticate differently.
pub async fn verify_sdk_mapping_writer_privileges(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    timeout: Duration,
) -> Result<SdkMappingWriterPrincipal, SdkMappingPrivilegeError> {
    use SdkMappingPrivilegeError as Error;
    if timeout.is_zero() || timeout > Duration::from_secs(30) {
        return Err(Error::Invalid);
    }
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, async {
        let mut connection = pool.acquire().await.map_err(|_| Error::Unknown)?;
        connection.close_on_drop();
        let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
        let principal = verify_sdk_mapping_writer_privileges_in_tx(&mut tx, authority).await?;
        tx.rollback().await.map_err(|_| Error::Unknown)?;
        Ok(principal)
    })
    .await
    .unwrap_or(Err(Error::Unknown));
    metrics::histogram!("astral_unified_sdk_mapping_privilege_check_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_sdk_mapping_privilege_check_total", "outcome" => match &result {
        Ok(_) => "checked", Err(Error::Invalid) => "invalid", Err(Error::Mismatch) => "mismatch", Err(Error::Unknown) => "unknown",
    }).increment(1);
    result
}

/// Same-connection check, intended immediately before mapping admission and
/// again before COMMIT. DDL ownership and metadata evidence are separate.
pub async fn verify_sdk_mapping_writer_privileges_in_tx(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
) -> Result<SdkMappingWriterPrincipal, SdkMappingPrivilegeError> {
    use SdkMappingPrivilegeError as Error;
    authority
        .verify_in_tx(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    let row = sqlx::query("SELECT CAST(CURRENT_USER() AS CHAR) AS account,CAST(CURRENT_ROLE() AS CHAR) AS active_roles")
        .fetch_one(&mut **tx).await.map_err(|_| Error::Unknown)?;
    let account: String = row.try_get("account").map_err(|_| Error::Unknown)?;
    let roles: String = row.try_get("active_roles").map_err(|_| Error::Unknown)?;
    if account.is_empty()
        || account.len() > 512
        || account.chars().any(char::is_control)
        || roles != "NONE"
    {
        return Err(Error::Mismatch);
    }
    let applicable_roles: i64 = sqlx::query_scalar(
        "SELECT CAST(COUNT(*) AS SIGNED) FROM information_schema.APPLICABLE_ROLES",
    )
    .fetch_one(&mut **tx)
    .await
    .map_err(|_| Error::Unknown)?;
    if applicable_roles != 0 {
        return Err(Error::Mismatch);
    }
    let mut rows = sqlx::query("SHOW GRANTS FOR CURRENT_USER").fetch(&mut **tx);
    let mut grants = Vec::new();
    while let Some(row) = rows.try_next().await.map_err(|_| Error::Unknown)? {
        let value: String = row.try_get(0).map_err(|_| Error::Unknown)?;
        if value.len() > MAX_GRANT_BYTES || grants.len() >= MAX_GRANTS {
            return Err(Error::Mismatch);
        }
        grants.push(value);
    }
    drop(rows);
    validate_grants(authority.database_name(), &grants)?;
    grants.sort_unstable();
    authority
        .verify_in_tx(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-sdk/mapping-writer-principal/1\0");
    hash.update(authority.fingerprint());
    hash.update((account.len() as u64).to_be_bytes());
    hash.update(account.as_bytes());
    for grant in grants {
        hash.update((grant.len() as u64).to_be_bytes());
        hash.update(grant.as_bytes());
    }
    Ok(SdkMappingWriterPrincipal {
        fingerprint: hash.finalize().into(),
        account_fingerprint: account_fingerprint(authority, &account),
        authority_fingerprint: authority.fingerprint(),
    })
}

fn validate_grants(database: &str, grants: &[String]) -> Result<(), SdkMappingPrivilegeError> {
    use SdkMappingPrivilegeError as Error;
    let quoted_database = format!("`{}`", database.replace('`', "``"));
    let schema_scope = format!("{quoted_database}.*");
    let table_prefix = format!("{quoted_database}.`");
    let mut global_usage = false;
    let mut table_grants: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for grant in grants {
        if grant.contains("WITH GRANT OPTION") || grant.chars().any(char::is_control) {
            return Err(Error::Mismatch);
        }
        let content = grant.strip_prefix("GRANT ").ok_or(Error::Mismatch)?;
        let (permissions, rest) = content.split_once(" ON ").ok_or(Error::Mismatch)?;
        let (scope, grantee) = rest.split_once(" TO ").ok_or(Error::Mismatch)?;
        if grantee.is_empty() || grantee.contains(" WITH ") || grantee.contains(" AS ") {
            return Err(Error::Mismatch);
        }
        let privileges: BTreeSet<_> = permissions.split(", ").collect();
        if privileges.is_empty() || privileges.iter().any(|p| p.is_empty()) {
            return Err(Error::Mismatch);
        }
        if scope == "*.*" {
            if privileges != BTreeSet::from(["USAGE"]) {
                return Err(Error::Mismatch);
            }
            global_usage = true;
        } else if scope == schema_scope {
            // Database-level grants can treat unescaped '_' and '%' as
            // wildcards. Require exact table grants regardless of server mode.
            return Err(Error::Mismatch);
        } else {
            let table = scope
                .strip_prefix(&table_prefix)
                .and_then(|s| s.strip_suffix('`'))
                .filter(|name| {
                    !name.is_empty()
                        && name.len() <= 64
                        && name
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                })
                .ok_or(Error::Mismatch)?;
            let allowed: &[&str] = if APPEND_ONLY.contains(&table) {
                &["SELECT", "INSERT"]
            } else if MARKERS.contains(&table) || table.ends_with("_run") {
                &["SELECT"]
            } else if SOURCES.contains(&table) {
                &["SELECT", "INSERT", "UPDATE"]
            } else {
                &["SELECT", "INSERT", "UPDATE", "DELETE"]
            };
            if privileges.iter().any(|p| !allowed.contains(p)) {
                return Err(Error::Mismatch);
            }
            table_grants
                .entry(table.to_owned())
                .or_default()
                .extend(privileges.into_iter().map(str::to_owned));
        }
    }
    if !global_usage {
        return Err(Error::Mismatch);
    }
    let has = |table: &str, privilege: &str| {
        table_grants
            .get(table)
            .is_some_and(|p| p.contains(privilege))
    };
    for table in [HISTORY, CHANGE, "unified_auth_deny_audit"] {
        if !has(table, "SELECT") || !has(table, "INSERT") {
            return Err(Error::Mismatch);
        }
    }
    for table in SOURCES {
        if !has(table, "SELECT") || !has(table, "INSERT") || !has(table, "UPDATE") {
            return Err(Error::Mismatch);
        }
    }
    for table in MARKERS {
        if !has(table, "SELECT") {
            return Err(Error::Mismatch);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grants() -> Vec<String> {
        let mut lines = vec!["GRANT USAGE ON *.* TO `writer`@`%`".into()];
        for table in [HISTORY, CHANGE, "unified_auth_deny_audit"] {
            lines.push(format!(
                "GRANT SELECT, INSERT ON `test_db`.`{table}` TO `writer`@`%`"
            ));
        }
        for table in SOURCES {
            lines.push(format!(
                "GRANT SELECT, INSERT, UPDATE ON `test_db`.`{table}` TO `writer`@`%`"
            ));
        }
        for table in MARKERS {
            lines.push(format!(
                "GRANT SELECT ON `test_db`.`{table}` TO `writer`@`%`"
            ));
        }
        lines
    }

    #[test]
    fn rejects_history_mutation_broad_grants_and_role_escalation() {
        let valid = grants();
        assert_eq!(validate_grants("test_db", &valid), Ok(()));
        for extra in [
            "GRANT UPDATE ON `test_db`.`unified_auth_sdk_mapping_history` TO `writer`@`%`",
            "GRANT DELETE ON `test_db`.`unified_auth_sdk_mapping_change` TO `writer`@`%`",
            "GRANT UPDATE ON `test_db`.* TO `writer`@`%`",
            "GRANT SELECT ON `test_db`.* TO `writer`@`%`",
            "GRANT SYSTEM_USER ON *.* TO `writer`@`%`",
            "GRANT `admin_role`@`%` TO `writer`@`%`",
            "GRANT EXECUTE ON PROCEDURE `test_db`.`mutate` TO `writer`@`%`",
            "GRANT SELECT ON `test_db`.* TO `writer`@`%` WITH GRANT OPTION",
        ] {
            let mut altered = valid.clone();
            altered.push(extra.into());
            assert_eq!(
                validate_grants("test_db", &altered),
                Err(SdkMappingPrivilegeError::Mismatch),
                "{extra}"
            );
        }
        let mut missing = valid;
        missing.retain(|grant| !grant.contains("mapping_history`"));
        assert_eq!(
            validate_grants("test_db", &missing),
            Err(SdkMappingPrivilegeError::Mismatch)
        );
    }
}
