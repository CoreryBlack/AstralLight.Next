//! Point-in-time trigger observation using a separate privileged inspector.
//!
//! An observation is not an authorization, signed deployment attestation,
//! DDL fence, or proof that other writers are restricted. The inspecting
//! credential must be short-lived and must not be given to a runtime service.

use std::time::{Duration, Instant};

use futures_util::TryStreamExt;
use sha2::{Digest, Sha256};
use sqlx::{Connection, MySql, MySqlPool, Row, Transaction};

use crate::UnifiedDatabaseAuthority;

use super::{privileges::account_fingerprint, SdkMappingWriterPrincipal};

const MAX_GRANTS: usize = 512;
const MAX_GRANT_BYTES: usize = 8 * 1024;

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum SdkMappingTriggerObservationError {
    #[error("invalid trigger observation configuration")]
    Invalid,
    #[error("inspector privileges or trigger metadata do not match")]
    Mismatch,
    #[error("trigger observation is unknown")]
    Unknown,
}

/// A bounded observation of an entire schema, tied to the checked writer.
/// Later DDL or failover can invalidate it immediately.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SdkMappingTriggerObservation {
    authority_fingerprint: [u8; 32],
    writer_fingerprint: [u8; 32],
    inspector_fingerprint: [u8; 32],
    started_at: i64,
    observed_at: i64,
}

impl SdkMappingTriggerObservation {
    pub fn authority_fingerprint(&self) -> [u8; 32] {
        self.authority_fingerprint
    }

    pub fn writer_fingerprint(&self) -> [u8; 32] {
        self.writer_fingerprint
    }

    pub fn inspector_fingerprint(&self) -> [u8; 32] {
        self.inspector_fingerprint
    }

    pub fn started_at(&self) -> i64 {
        self.started_at
    }

    pub fn observed_at(&self) -> i64 {
        self.observed_at
    }
}

/// Inspect the whole selected schema, not just tables visible to the writer.
/// The separate inspector must have a direct global TRIGGER grant and no
/// applicable roles or partial revokes; a restricted account's empty
/// information_schema result does not establish complete visibility.
pub async fn inspect_sdk_mapping_trigger_absence(
    inspector_pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    writer: &SdkMappingWriterPrincipal,
    timeout: Duration,
) -> Result<SdkMappingTriggerObservation, SdkMappingTriggerObservationError> {
    use SdkMappingTriggerObservationError as Error;
    if timeout.is_zero()
        || timeout > Duration::from_secs(30)
        || writer.authority_fingerprint() != authority.fingerprint()
    {
        return Err(Error::Invalid);
    }
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, async {
        let mut connection = inspector_pool.acquire().await.map_err(|_| Error::Unknown)?;
        // Never return a privileged inspector connection to the pool.
        connection.close_on_drop();
        let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
        authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(|_| Error::Unknown)?;
        let started_at = crate::unified_authority::database_time(&mut tx)
            .await
            .map_err(|_| Error::Unknown)?;
        let before = inspector_identity(&mut tx, authority, writer).await?;
        let triggers: i64 = sqlx::query_scalar(
            "SELECT CAST(COUNT(*) AS SIGNED) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA=DATABASE()",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| Error::Unknown)?;
        if triggers != 0 {
            return Err(Error::Mismatch);
        }
        let after = inspector_identity(&mut tx, authority, writer).await?;
        let observed_at = crate::unified_authority::database_time(&mut tx)
            .await
            .map_err(|_| Error::Unknown)?;
        authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(|_| Error::Unknown)?;
        if before != after || observed_at < started_at {
            return Err(Error::Unknown);
        }
        tx.rollback().await.map_err(|_| Error::Unknown)?;
        Ok(SdkMappingTriggerObservation {
            authority_fingerprint: authority.fingerprint(),
            writer_fingerprint: writer.fingerprint(),
            inspector_fingerprint: before,
            started_at,
            observed_at,
        })
    })
    .await
    .unwrap_or(Err(Error::Unknown));
    metrics::histogram!("astral_unified_sdk_trigger_observation_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_sdk_trigger_observation_total", "outcome" => match &result {
        Ok(_) => "observed", Err(Error::Invalid) => "invalid",
        Err(Error::Mismatch) => "mismatch", Err(Error::Unknown) => "unknown",
    })
    .increment(1);
    result
}

async fn inspector_identity(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    writer: &SdkMappingWriterPrincipal,
) -> Result<[u8; 32], SdkMappingTriggerObservationError> {
    use SdkMappingTriggerObservationError as Error;
    let row = sqlx::query("SELECT CAST(CURRENT_USER() AS CHAR) AS account,CAST(CURRENT_ROLE() AS CHAR) AS active_roles")
        .fetch_one(&mut **tx).await.map_err(|_| Error::Unknown)?;
    let account: String = row.try_get("account").map_err(|_| Error::Unknown)?;
    let roles: String = row.try_get("active_roles").map_err(|_| Error::Unknown)?;
    if account.is_empty()
        || account.len() > 512
        || account.chars().any(char::is_control)
        || roles != "NONE"
        || account_fingerprint(authority, &account) == writer.account_fingerprint()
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
        let grant: String = row.try_get(0).map_err(|_| Error::Unknown)?;
        if grant.len() > MAX_GRANT_BYTES || grants.len() >= MAX_GRANTS {
            return Err(Error::Mismatch);
        }
        grants.push(grant);
    }
    drop(rows);
    if !has_complete_trigger_visibility(&grants) {
        return Err(Error::Mismatch);
    }
    grants.sort_unstable();
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-sdk/trigger-inspector/1\0");
    hash.update(account_fingerprint(authority, &account));
    for grant in grants {
        hash.update((grant.len() as u64).to_be_bytes());
        hash.update(grant.as_bytes());
    }
    Ok(hash.finalize().into())
}

fn has_complete_trigger_visibility(grants: &[String]) -> bool {
    let mut global_trigger = false;
    for grant in grants {
        if grant.chars().any(char::is_control) || !grant.starts_with("GRANT ") {
            // In particular, reject MySQL partial REVOKE entries.
            return false;
        }
        let Some((permissions, scope_and_grantee)) = grant[6..].split_once(" ON ") else {
            return false;
        };
        let Some((scope, _)) = scope_and_grantee.split_once(" TO ") else {
            return false;
        };
        if scope == "*.*"
            && permissions
                .split(", ")
                .any(|permission| permission == "TRIGGER" || permission == "ALL PRIVILEGES")
        {
            global_trigger = true;
        }
    }
    global_trigger
}

#[cfg(test)]
mod tests {
    use super::has_complete_trigger_visibility;

    #[test]
    fn full_direct_visibility_is_required_without_partial_revokes() {
        let global = "GRANT SELECT, TRIGGER ON *.* TO `inspector`@`%`".to_owned();
        assert!(has_complete_trigger_visibility(std::slice::from_ref(
            &global
        )));
        assert!(has_complete_trigger_visibility(&[
            "GRANT ALL PRIVILEGES ON *.* TO `root`@`%` WITH GRANT OPTION".to_owned(),
        ]));
        for grants in [
            vec!["GRANT TRIGGER ON `db`.* TO `inspector`@`%`".to_owned()],
            vec!["GRANT SELECT ON *.* TO `inspector`@`%`".to_owned()],
            vec![
                global.clone(),
                "REVOKE TRIGGER ON `db`.* FROM `inspector`@`%`".to_owned(),
            ],
            vec![
                global.clone(),
                "GRANT `role`@`%` TO `inspector`@`%`".to_owned(),
            ],
        ] {
            assert!(!has_complete_trigger_visibility(&grants));
        }
    }
}
