//! Resolve a deployment-pinned or signed, initially empty rule-set genesis.

use astral_db::unified_publication::{
    resolve_dynamic_rule_set_bootstrap, resolve_dynamic_rule_set_bootstrap_in_transaction,
    DynamicRuleSetBootstrapError,
};
use astral_types::unified_authorization::{
    PublicationBootstrapAnchor, PublicationScope, PublicationScopeKind,
};
use sqlx::{MySql, Transaction};

use super::{scope_key, UnifiedBootstrapSelfAuthority};

impl UnifiedBootstrapSelfAuthority {
    pub(super) async fn resolve_rule_set_anchor(
        &self,
        scope: PublicationScope,
    ) -> Result<PublicationBootstrapAnchor, DynamicRuleSetBootstrapError> {
        if scope.kind != PublicationScopeKind::SharedRuleSet {
            return Err(DynamicRuleSetBootstrapError::Invalid);
        }
        if let Some(anchor) = self.anchors.get(&scope_key(scope)) {
            return Ok(anchor.clone());
        }
        resolve_dynamic_rule_set_bootstrap(
            &self.read_pool,
            &self.database,
            scope,
            self.signer.verifying_key().to_bytes(),
            self.limits.timeout,
        )
        .await
    }

    pub(super) async fn resolve_rule_set_anchor_in_transaction(
        &self,
        tx: &mut Transaction<'_, MySql>,
        scope: PublicationScope,
    ) -> Result<PublicationBootstrapAnchor, DynamicRuleSetBootstrapError> {
        if scope.kind != PublicationScopeKind::SharedRuleSet {
            return Err(DynamicRuleSetBootstrapError::Invalid);
        }
        if let Some(anchor) = self.anchors.get(&scope_key(scope)) {
            return Ok(anchor.clone());
        }
        resolve_dynamic_rule_set_bootstrap_in_transaction(
            tx,
            &self.database,
            scope,
            self.signer.verifying_key().to_bytes(),
        )
        .await
    }
}
