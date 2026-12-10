//! Resolve an externally pinned or governed empty-card publication anchor.

use super::{scope_key, UnifiedBootstrapSelfAuthority};
use astral_db::unified_publication::{
    resolve_dynamic_card_bootstrap, resolve_dynamic_card_bootstrap_in_transaction,
    DynamicCardBootstrapError,
};
use astral_types::unified_authorization::{
    PublicationBootstrapAnchor, PublicationScope, PublicationScopeKind,
};
use sqlx::{MySql, Transaction};

impl UnifiedBootstrapSelfAuthority {
    pub(super) async fn resolve_card_anchor_in_transaction(
        &self,
        tx: &mut Transaction<'_, MySql>,
        scope: PublicationScope,
    ) -> Result<PublicationBootstrapAnchor, DynamicCardBootstrapError> {
        if scope.kind != PublicationScopeKind::CardBindings {
            return Err(DynamicCardBootstrapError::Invalid);
        }
        if let Some(anchor) = self.anchors.get(&scope_key(scope)) {
            return Ok(anchor.clone());
        }
        resolve_dynamic_card_bootstrap_in_transaction(
            tx,
            &self.database,
            scope,
            self.signer.verifying_key().to_bytes(),
        )
        .await
    }
    pub(super) async fn resolve_card_anchor(
        &self,
        scope: PublicationScope,
    ) -> Result<PublicationBootstrapAnchor, DynamicCardBootstrapError> {
        if scope.kind != PublicationScopeKind::CardBindings {
            return Err(DynamicCardBootstrapError::Invalid);
        }
        if let Some(anchor) = self.anchors.get(&scope_key(scope)) {
            return Ok(anchor.clone());
        }
        resolve_dynamic_card_bootstrap(
            &self.pool,
            &self.database,
            scope,
            self.signer.verifying_key().to_bytes(),
            self.limits.timeout,
        )
        .await
    }
}
