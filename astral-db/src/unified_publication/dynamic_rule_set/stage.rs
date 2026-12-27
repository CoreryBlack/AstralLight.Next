//! Stage a confirmed source rule set and its signed genesis in one transaction.

use std::time::Duration;

use astral_common::unified_gateway::UNIFIED_RULE_SET_CREATION_PATH;
use astral_types::unified_authorization::PublicationBootstrapAnchor;

use crate::{
    unified_candidate::LockedRuleSetCreationScope,
    unified_publication::{
        stage_scope_bootstrap_in_tx, PublicationReadBudget, ScopeBootstrapBudget,
        ScopeBootstrapError,
    },
    UnifiedDatabaseAuthority,
};

use super::{
    verify_dynamic_rule_set_bootstrap, DynamicRuleSetBootstrapError as Error,
    DynamicRuleSetBootstrapMaterial,
};

/// Stage only. The owner must recheck the engine under the retained locks,
/// commit once and independently reconcile the resulting authoritative state.
pub async fn stage_dynamic_rule_set_creation(
    scope: &mut LockedRuleSetCreationScope<'_, '_>,
    authority: &UnifiedDatabaseAuthority,
    material: &DynamicRuleSetBootstrapMaterial,
    signature: [u8; 64],
    pinned_key: [u8; 32],
    timeout: Duration,
) -> Result<PublicationBootstrapAnchor, Error> {
    if timeout.is_zero() || timeout > Duration::from_secs(30) {
        return Err(Error::Invalid);
    }
    let context = scope.context();
    if context.path_and_query != UNIFIED_RULE_SET_CREATION_PATH
        || scope.existing()
        || material.database_fingerprint != authority.fingerprint()
        || material.operation_id != context.operation_id.ok_or(Error::Invalid)?
        || material.tenant_id != context.identity.tenant_id
        || material.rule_set_id != scope.rule_set_id()
        || material.actor != scope.actor()
        || material.actor_session_id != context.session_id
        || material.scope_id != scope.scope_id()
        || material.request_digest != context.body_digest
        || material.issued_at < scope.observed_at()
    {
        return Err(Error::Conflict);
    }
    let anchor = material.anchor(signature)?;
    if verify_dynamic_rule_set_bootstrap(&material.initial, &anchor, authority, pinned_key)?
        != *material
    {
        return Err(Error::Conflict);
    }
    let source = material.initial_source();
    let version = source.current_version.ok_or(Error::Invalid)?;
    let read = PublicationReadBudget::new(8, 8, 8, 16, timeout).map_err(|_| Error::Invalid)?;
    let budget = ScopeBootstrapBudget::new(read, 64, timeout).map_err(|_| Error::Invalid)?;
    tokio::time::timeout(timeout, async {
        let now = scope.database_time(authority, timeout).await.map_err(|_| Error::Unknown)?;
        if now < material.issued_at || now >= material.valid_until {
            return Err(Error::Conflict);
        }
        // Even a malformed pre-existing orphan cannot become an implicit grant.
        let existing: Option<i32> = sqlx::query_scalar(
            "SELECT 1 FROM memory_card_rule_set_binding WHERE rule_set_id=? LIMIT 1 FOR UPDATE",
        )
        .bind(material.rule_set_id.as_bytes().as_slice())
        .fetch_optional(&mut **scope.transaction()).await.map_err(|_| Error::Unknown)?;
        if existing.is_some() { return Err(Error::Conflict); }
        sqlx::query("INSERT INTO memory_rule_set (rule_set_id,owner_tenant_id,current_version_bytes,status,generation) VALUES (?,?,?,'ACTIVE',1)")
            .bind(material.rule_set_id.as_bytes().as_slice())
            .bind(material.tenant_id.as_bytes().as_slice())
            .bind(&version.version)
            .execute(&mut **scope.transaction()).await.map_err(|_| Error::Unknown)?;
        sqlx::query("INSERT INTO memory_rule_set_version (rule_set_id,version_bytes,content_bytes,timestamp_bytes,hash_input_bytes,hash_bytes) VALUES (?,?,?,?,?,?)")
            .bind(material.rule_set_id.as_bytes().as_slice())
            .bind(&version.version)
            .bind(&version.content)
            .bind(&version.timestamp)
            .bind(&version.hash_input)
            .bind(&version.hash)
            .execute(&mut **scope.transaction()).await.map_err(|_| Error::Unknown)?;
        let confirmation=source.change_confirmations.first().ok_or(Error::Invalid)?;
        sqlx::query("INSERT INTO memory_rule_set_change_confirmation (confirmation_id,rule_set_id,version_bytes,confirmer_user_id,affected_scope_bytes,operation_id,confirmed_at_bytes) VALUES (?,?,?,?,?,?,?)")
            .bind(confirmation.confirmation_id.as_bytes().as_slice())
            .bind(confirmation.rule_set_id.as_bytes().as_slice()).bind(&confirmation.version)
            .bind(confirmation.confirmer_user_id.as_bytes().as_slice()).bind(&confirmation.affected_scope)
            .bind(&confirmation.operation_id).bind(&confirmation.confirmed_at)
            .execute(&mut **scope.transaction()).await.map_err(|_| Error::Unknown)?;
        stage_scope_bootstrap_in_tx(scope.transaction(), authority, &anchor, budget)
            .await.map_err(|error| match error {
                ScopeBootstrapError::InvalidRequest => Error::Invalid,
                ScopeBootstrapError::Conflict | ScopeBootstrapError::Stale
                | ScopeBootstrapError::Incomplete | ScopeBootstrapError::BudgetExceeded => Error::Conflict,
                ScopeBootstrapError::Unknown => Error::Unknown,
            })?;
        crate::unified_rollback_request_guard::replica::inventory::record_creation(scope.transaction(), crate::unified_rollback_request_guard::replica::inventory::Creation::RuleSet(*material.rule_set_id.as_bytes())).await.map_err(|_| Error::Unknown)?;
        let later = scope.database_time(authority, timeout).await.map_err(|_| Error::Unknown)?;
        if later < now || later >= material.valid_until { return Err(Error::Conflict); }
        Ok(anchor)
    }).await.unwrap_or(Err(Error::Unknown))
}
