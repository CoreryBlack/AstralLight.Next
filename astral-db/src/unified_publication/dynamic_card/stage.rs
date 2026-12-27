//! Stage a signed, empty card and its initial publication in one transaction.

use std::time::Duration;

use astral_common::unified_gateway::UNIFIED_USER_CARD_ISSUANCE_PATH;
use astral_types::unified_authorization::PublicationBootstrapAnchor;

use crate::{
    unified_candidate::LockedCardCreationScope,
    unified_publication::{
        stage_scope_bootstrap_in_tx, PublicationReadBudget, ScopeBootstrapBudget,
        ScopeBootstrapError,
    },
    UnifiedDatabaseAuthority,
};

use super::{
    verify_dynamic_card_bootstrap, DynamicCardBootstrapError as Error, DynamicCardBootstrapMaterial,
};

/// Stage only. The owning service must keep the same locks, perform a final
/// PolicyEngine recheck and clock check, commit once, then independently
/// reconcile. The supplied key must come from trusted deployment config.
pub async fn stage_dynamic_card_creation(
    scope: &mut LockedCardCreationScope<'_, '_>,
    authority: &UnifiedDatabaseAuthority,
    material: &DynamicCardBootstrapMaterial,
    signature: [u8; 64],
    pinned_key: [u8; 32],
    timeout: Duration,
) -> Result<PublicationBootstrapAnchor, Error> {
    if timeout.is_zero() || timeout > Duration::from_secs(30) {
        return Err(Error::Invalid);
    }
    let context = scope.context();
    if context.path_and_query != UNIFIED_USER_CARD_ISSUANCE_PATH
        || scope.existing()
        || material.database_fingerprint != authority.fingerprint()
        || material.operation_id != context.operation_id.ok_or(Error::Invalid)?
        || material.tenant_id != context.identity.tenant_id
        || material.user_card_id != scope.user_card_id()
        || material.beneficiary_user_id != scope.beneficiary_user_id()
        || material.actor != scope.actor()
        || material.actor_session_id != context.session_id
        || material.scope_id != scope.scope_id()
        || material.request_digest != context.body_digest
        || material.issued_at < scope.observed_at()
    {
        return Err(Error::Conflict);
    }
    let anchor = material.anchor(signature)?;
    if verify_dynamic_card_bootstrap(&anchor, authority, pinned_key)? != *material {
        return Err(Error::Conflict);
    }
    let read = PublicationReadBudget::new(8, 8, 8, 16, timeout).map_err(|_| Error::Invalid)?;
    let budget = ScopeBootstrapBudget::new(read, 64, timeout).map_err(|_| Error::Invalid)?;
    tokio::time::timeout(timeout, async {
        let now = scope.database_time(authority, timeout).await.map_err(|_| Error::Unknown)?;
        if now < material.issued_at || now >= material.valid_until {
            return Err(Error::Conflict);
        }
        sqlx::query("INSERT INTO memory_user_card (user_card_id,user_id,tenant_id,status,binding_set_generation) VALUES (?,?,?,'ACTIVE',1)")
            .bind(material.user_card_id.as_bytes().as_slice())
            .bind(material.beneficiary_user_id.as_bytes().as_slice())
            .bind(material.tenant_id.as_bytes().as_slice())
            .execute(&mut **scope.transaction()).await.map_err(|_| Error::Unknown)?;
        stage_scope_bootstrap_in_tx(scope.transaction(), authority, &anchor, budget)
            .await.map_err(|error| match error {
                ScopeBootstrapError::InvalidRequest => Error::Invalid,
                ScopeBootstrapError::Conflict | ScopeBootstrapError::Stale
                | ScopeBootstrapError::Incomplete | ScopeBootstrapError::BudgetExceeded => Error::Conflict,
                ScopeBootstrapError::Unknown => Error::Unknown,
            })?;
        crate::unified_rollback_request_guard::replica::inventory::record_creation(scope.transaction(), crate::unified_rollback_request_guard::replica::inventory::Creation::Card(*material.user_card_id.as_bytes())).await.map_err(|_| Error::Unknown)?;
        let later = scope.database_time(authority, timeout).await.map_err(|_| Error::Unknown)?;
        if later < now || later >= material.valid_until {
            return Err(Error::Conflict);
        }
        Ok(anchor)
    }).await.unwrap_or(Err(Error::Unknown))
}
