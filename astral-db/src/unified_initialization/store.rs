//! Transaction and independent reconciliation for the reviewed initial plan.

use std::{
    collections::BTreeSet,
    time::{Duration, Instant},
};

use astral_common::middleware::constant_time_eq;
use astral_types::unified_authorization::AuthorizationId;
use sqlx::{Connection, MySql, MySqlPool, Row, Transaction};

use crate::unified_publication::{
    stage_scope_bootstrap_in_tx, PublicationReadBudget, ScopeBootstrapBudget,
};

use super::{UnifiedInitialError as Error, UnifiedInitialPlan, MAX_TIMEOUT};

mod source;
mod verify;

const TABLES: &[&str] = &[
    "memory_user",
    "memory_identity_card",
    "unified_auth_credential",
    "memory_tenant",
    "memory_user_card",
    "unified_auth_session_family",
    "unified_auth_session",
    "unified_auth_access_token",
    "unified_auth_refresh_token",
    "unified_auth_session_issue",
    "unified_auth_session_logout",
    "unified_auth_session_refresh",
    "unified_auth_session_rotation",
    "unified_auth_session_rotation_outbox",
    "unified_auth_session_fence_inbox",
    "memory_rule_set",
    "memory_rule_set_version",
    "memory_card_rule_set_binding",
    "memory_binding_confirmation",
    "memory_rule_set_change_confirmation",
    "unified_auth_tenant_tree_head",
    "unified_auth_registry_head",
    "unified_auth_resource",
    "unified_auth_resource_action",
    "unified_auth_governance_batch",
    "unified_auth_operation",
    "unified_auth_governance_audit",
    "unified_auth_deny_audit",
    "unified_auth_mutation_outbox",
    "unified_auth_rollback_head",
    "unified_auth_replica_inventory",
    "unified_auth_atomic_scope_head",
    "unified_auth_atomic_scope_commit",
    "unified_auth_witnessed_governance",
    "unified_auth_publication_bootstrap",
];
const RETIRED_PROJECTION_TABLES: &[&str] = &[
    "unified_auth_partition_lease",
    "unified_auth_replica_startup",
    "unified_auth_replica_admission",
    "unified_auth_publication_record",
    "unified_auth_publication_event",
    "unified_auth_publication_head",
    "unified_auth_publication_lease",
    "unified_auth_publication_lease_claim",
];

/// A post-COMMIT observation of this exact initial plan, never a policy permit.
pub struct UnifiedInitialReceipt {
    operation_id: AuthorizationId,
    plan_digest: [u8; 32],
}

impl UnifiedInitialReceipt {
    pub fn operation_id(&self) -> AuthorizationId {
        self.operation_id
    }
    pub fn plan_digest(&self) -> [u8; 32] {
        self.plan_digest
    }
}

fn budget(timeout: Duration) -> Result<ScopeBootstrapBudget, Error> {
    let timeout = timeout.min(Duration::from_secs(30));
    let read = PublicationReadBudget::new(8, 8, 8, 16, timeout).map_err(|_| Error::Invalid)?;
    ScopeBootstrapBudget::new(read, 64, timeout).map_err(|_| Error::Invalid)
}

fn valid_timeout(timeout: Duration) -> Result<(), Error> {
    if timeout.is_zero() || timeout > MAX_TIMEOUT {
        Err(Error::Invalid)
    } else {
        Ok(())
    }
}

fn outcome(result: &Result<UnifiedInitialReceipt, Error>) -> &'static str {
    match result {
        Ok(_) => "reconciled",
        Err(Error::Invalid) => "invalid",
        Err(Error::Conflict) => "conflict",
        Err(Error::Unknown) => "unknown",
    }
}

fn phase_error(phase: &'static str, error: Error) -> Error {
    tracing::warn!(phase, error = ?error, "unified initialization stage failed");
    error
}

/// Execute exactly the independently reviewed digest. This method never
/// retries an ambiguous COMMIT; call `reconcile_unified_initialization` with
/// the same plan and writer before deciding how to recover.
pub async fn apply_unified_initialization(
    pool: &MySqlPool,
    plan: &UnifiedInitialPlan,
    approved_digest: &[u8; 32],
    timeout: Duration,
) -> Result<UnifiedInitialReceipt, Error> {
    valid_timeout(timeout)?;
    if !constant_time_eq(&plan.digest, approved_digest) {
        return Err(Error::Conflict);
    }
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, apply_inner(pool, plan, timeout))
        .await
        .unwrap_or(Err(Error::Unknown));
    metrics::histogram!("astral_unified_initialization_seconds", "operation" => "apply")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_initialization_total", "operation" => "apply", "outcome" => outcome(&result)).increment(1);
    tracing::info!(operation_id = %plan.spec.operation_id, outcome = outcome(&result), elapsed_ms = started.elapsed().as_millis() as u64, "unified initialization finished");
    result
}

async fn apply_inner(
    pool: &MySqlPool,
    plan: &UnifiedInitialPlan,
    timeout: Duration,
) -> Result<UnifiedInitialReceipt, Error> {
    let mut connection = pool.acquire().await.map_err(|_| Error::Unknown)?;
    connection.close_on_drop();
    // Serialize first-time initialization without relying on a schema or
    // migration marker row. The name is scoped to the configured writer and
    // database, and closing this dedicated connection releases the lock.
    let fingerprint = plan.authority.fingerprint();
    let lock_name = format!("astral-unified-init-{}", hex::encode(&fingerprint[..20]));
    let lock_wait_seconds = timeout.as_secs().min(30) as i64;
    let acquired: Option<i64> = sqlx::query_scalar("SELECT GET_LOCK(?, ?)")
        .bind(&lock_name)
        .bind(lock_wait_seconds)
        .fetch_one(&mut *connection)
        .await
        .map_err(|_| Error::Unknown)?;
    if acquired != Some(1) {
        return Err(Error::Unknown);
    }
    sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(&mut *connection)
        .await
        .map_err(|_| Error::Unknown)?;
    let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
    let staged = async {
        plan.authority.verify_in_tx(&mut tx).await.map_err(|_| Error::Unknown)?;
        check_schema(&mut tx).await.map_err(|error| phase_error("schema", error))?;
        let current: Option<Vec<u8>> = sqlx::query_scalar("SELECT approval_digest FROM unified_auth_publication_bootstrap WHERE bootstrap_id=? FOR UPDATE")
            .bind(plan.card_anchor.bootstrap_id().as_bytes().as_slice())
            .fetch_optional(&mut *tx).await.map_err(|_| Error::Unknown)?;
        if let Some(current) = current {
            if !constant_time_eq(&current, &plan.digest) { return Err(Error::Conflict); }
            // A previous outcome may have committed. Do not replay source rows.
            return Ok(false);
        }
        check_empty_namespace(&mut tx).await.map_err(|error| phase_error("empty_namespace", error))?;
        let now = checked_time(&mut tx).await.map_err(|error| phase_error("clock", error))?;
        if plan.spec.confirmed_at > now { return Err(Error::Conflict); }
        source::insert(&mut tx, plan).await.map_err(|error| phase_error("source", error))?;
        let write_budget = budget(timeout)?;
        stage_scope_bootstrap_in_tx(&mut tx, &plan.authority, &plan.card_anchor, write_budget).await.map_err(|_| phase_error("card_scope_bootstrap", Error::Unknown))?;
        stage_scope_bootstrap_in_tx(&mut tx, &plan.authority, &plan.rule_anchor, write_budget).await.map_err(|_| phase_error("ruleset_scope_bootstrap", Error::Unknown))?;
        let later = checked_time(&mut tx).await?;
        if later < now { return Err(Error::Unknown); }
        plan.authority.verify_in_tx(&mut tx).await.map_err(|_| Error::Unknown)?;
        Ok(true)
    }.await;
    match staged {
        Ok(true) => tx.commit().await.map_err(|_| Error::Unknown)?,
        Ok(false) => tx.rollback().await.map_err(|_| Error::Unknown)?,
        Err(error) => {
            return match tx.rollback().await {
                Ok(()) => Err(error),
                Err(_) => Err(Error::Unknown),
            };
        }
    }
    drop(connection);
    verify::reconcile(pool, plan, timeout).await
}

/// Read the exact plan and both committed initial publications from the same
/// writer. A missing record does not prove rollback and remains UNKNOWN.
pub async fn reconcile_unified_initialization(
    pool: &MySqlPool,
    plan: &UnifiedInitialPlan,
    approved_digest: &[u8; 32],
    timeout: Duration,
) -> Result<UnifiedInitialReceipt, Error> {
    valid_timeout(timeout)?;
    if !constant_time_eq(&plan.digest, approved_digest) {
        return Err(Error::Conflict);
    }
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, verify::reconcile(pool, plan, timeout))
        .await
        .unwrap_or(Err(Error::Unknown));
    metrics::histogram!("astral_unified_initialization_seconds", "operation" => "reconcile")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_initialization_total", "operation" => "reconcile", "outcome" => outcome(&result)).increment(1);
    result
}

async fn checked_time(tx: &mut Transaction<'_, MySql>) -> Result<i64, Error> {
    let now = crate::unified_authority::database_time(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    let local: i64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| Error::Unknown)?
        .as_secs()
        .try_into()
        .map_err(|_| Error::Unknown)?;
    if now.abs_diff(local) > 30 {
        return Err(Error::Unknown);
    }
    Ok(now)
}

async fn check_schema(tx: &mut Transaction<'_, MySql>) -> Result<(), Error> {
    let rows = sqlx::query("SELECT CAST(TABLE_NAME AS BINARY) AS TABLE_NAME,CAST(ENGINE AS BINARY) AS ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND (LEFT(LOWER(TABLE_NAME),13)='unified_auth_' OR LEFT(LOWER(TABLE_NAME),7)='memory_') AND TABLE_TYPE='BASE TABLE'")
        .fetch_all(&mut **tx)
        .await
        .map_err(|_| Error::Unknown)?;
    let mut actual = BTreeSet::new();
    for row in rows {
        let table: Vec<u8> = row.try_get("TABLE_NAME").map_err(|_| Error::Unknown)?;
        let engine: Option<Vec<u8>> = row.try_get("ENGINE").map_err(|_| Error::Unknown)?;
        if engine.as_deref() != Some(b"InnoDB".as_slice()) || !actual.insert(table) {
            return Err(Error::Conflict);
        }
    }
    let expected: BTreeSet<Vec<u8>> = TABLES.iter().map(|name| name.as_bytes().to_vec()).collect();
    if !expected.is_subset(&actual)
        || RETIRED_PROJECTION_TABLES
            .iter()
            .any(|name| actual.contains(name.as_bytes()))
    {
        return Err(Error::Conflict);
    }
    Ok(())
}

async fn check_empty_namespace(tx: &mut Transaction<'_, MySql>) -> Result<(), Error> {
    let rows = sqlx::query("SELECT CAST(TABLE_NAME AS BINARY) AS TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND (LEFT(LOWER(TABLE_NAME),13)='unified_auth_' OR LEFT(LOWER(TABLE_NAME),7)='memory_') AND TABLE_TYPE='BASE TABLE'")
        .fetch_all(&mut **tx).await.map_err(|error| {
            tracing::warn!(reason = %error, "cannot inspect initialization tables");
            Error::Unknown
        })?;
    let mut checks = Vec::new();
    for row in rows {
        let table: Vec<u8> = row.try_get("TABLE_NAME").map_err(|error| {
            tracing::warn!(reason = %error, "cannot decode initialization table name");
            Error::Unknown
        })?;
        let table = std::str::from_utf8(&table).map_err(|error| {
            tracing::warn!(reason = %error, "cannot decode initialization table name as UTF-8");
            Error::Unknown
        })?;
        // Names are read from information_schema, then quoted as identifiers.
        // Doubling backticks keeps metadata-derived names from changing SQL.
        let quoted = table.replace('`', "``");
        checks.push(format!("EXISTS(SELECT 1 FROM `{quoted}` LIMIT 1)"));
    }
    if checks.is_empty() {
        return Err(Error::Conflict);
    }
    let sql = format!("SELECT CAST(({}) AS SIGNED)", checks.join(" OR "));
    let occupied: i64 = sqlx::query_scalar(&sql)
        .fetch_one(&mut **tx)
        .await
        .map_err(|error| {
            tracing::warn!(reason = %error, "cannot inspect initialization table contents");
            Error::Unknown
        })?;
    if occupied != 0 {
        return Err(Error::Conflict);
    }
    Ok(())
}
