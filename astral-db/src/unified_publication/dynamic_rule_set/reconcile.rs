//! Independently reconcile an empty-rule-set genesis on the writer snapshot.

use std::time::Duration;

use astral_types::unified_authorization::{PublicationBootstrapAnchor, PublicationScope};
use sqlx::{Connection, MySql, MySqlPool, Row, Transaction};

use crate::{
    unified_candidate::capture_publication_source_in_tx,
    unified_governance_admission::UnifiedGovernanceAdmissionVerifier,
    unified_publication::{read_committed_publication_chain_in_tx, PublicationReadBudget},
    UnifiedDatabaseAuthority,
};

use super::{
    resolve_dynamic_rule_set_bootstrap_in_transaction, verify_dynamic_rule_set_bootstrap,
    DynamicRuleSetBootstrapError as Error, DynamicRuleSetBootstrapMaterial, MAX_TIMEOUT,
};

/// A consistent publication/source receipt, not a current session or ALLOW.
pub struct DynamicRuleSetCreationReceipt {
    anchor: PublicationBootstrapAnchor,
    material: DynamicRuleSetBootstrapMaterial,
}

impl DynamicRuleSetCreationReceipt {
    pub fn anchor(&self) -> &PublicationBootstrapAnchor {
        &self.anchor
    }
    pub fn material(&self) -> &DynamicRuleSetBootstrapMaterial {
        &self.material
    }
}

/// Missing state or an unreachable writer cannot prove rollback. The caller
/// must correlate the returned signed material with the original operation.
pub async fn reconcile_dynamic_rule_set_creation(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    scope: PublicationScope,
    pinned_key: [u8; 32],
    timeout: Duration,
) -> Result<DynamicRuleSetCreationReceipt, Error> {
    if timeout.is_zero() || timeout > MAX_TIMEOUT {
        return Err(Error::Invalid);
    }
    tokio::time::timeout(timeout, async {
        let mut connection = pool.acquire().await.map_err(|_| Error::Unknown)?;
        connection.close_on_drop();
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *connection)
            .await
            .map_err(|_| Error::Unknown)?;
        let mut tx = connection
            .begin_with("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")
            .await
            .map_err(|_| Error::Unknown)?;
        let receipt = reconcile_dynamic_rule_set_creation_in_transaction(
            &mut tx, authority, scope, pinned_key, timeout,
        )
        .await?;
        tx.rollback().await.map_err(|_| Error::Unknown)?;
        Ok(receipt)
    })
    .await
    .unwrap_or(Err(Error::Unknown))
}

/// The caller owns the same transaction, timeout, rollback and retained locks.
pub async fn reconcile_dynamic_rule_set_creation_in_transaction(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    scope: PublicationScope,
    pinned_key: [u8; 32],
    timeout: Duration,
) -> Result<DynamicRuleSetCreationReceipt, Error> {
    if timeout.is_zero() || timeout > MAX_TIMEOUT {
        return Err(Error::Invalid);
    }
    tokio::time::timeout(timeout, async {
        let anchor = resolve_dynamic_rule_set_bootstrap_in_transaction(tx, authority, scope, pinned_key).await?;
        let material = verify_dynamic_rule_set_bootstrap(&anchor, authority, pinned_key)?;
        let budget = PublicationReadBudget::new(64, 64, 64, 64, timeout).map_err(|_| Error::Invalid)?;
        let chain = read_committed_publication_chain_in_tx(tx, &anchor, budget)
            .await.map_err(|_| Error::Unknown)?;
        let verifier = UnifiedGovernanceAdmissionVerifier::new(authority.clone(), pinned_key)
            .map_err(|_| Error::Invalid)?;
        chain.verify_governance_admissions(&verifier).map_err(|_| Error::Conflict)?;
        let row = sqlx::query("SELECT LEFT(owner_tenant_id,17) AS owner_tenant_id FROM unified_auth_rule_set WHERE rule_set_id=?")
            .bind(scope.aggregate_id.as_bytes().as_slice()).fetch_optional(&mut **tx).await
            .map_err(|_| Error::Unknown)?.ok_or(Error::Unknown)?;
        let tenant: Vec<u8> = row.try_get("owner_tenant_id").map_err(|_| Error::Unknown)?;
        if tenant != material.tenant_id.as_bytes() { return Err(Error::Conflict); }
        let now = crate::unified_authority::database_time(tx).await.map_err(|_| Error::Unknown)?;
        if now < material.issued_at { return Err(Error::Unknown); }
        let source = capture_publication_source_in_tx(tx, scope, now, 64, timeout, astral_types::unified_authorization::RuleVersionRead::Full)
            .await.map_err(|_| Error::Unknown)?;
        if source.generation != chain.head().source_generation || source.artifact_hash != chain.head().artifact_hash {
            return Err(Error::Unknown);
        }
        let later = crate::unified_authority::database_time(tx).await.map_err(|_| Error::Unknown)?;
        if later < now { return Err(Error::Unknown); }
        authority.verify_in_tx(tx).await.map_err(|_| Error::Unknown)?;
        Ok(DynamicRuleSetCreationReceipt { anchor, material })
    }).await.unwrap_or(Err(Error::Unknown))
}
