//! Local tenant-path observations with scoped invalidation.
use std::time::Instant;

use super::{
    ContentCollection as C, ContentFamily as F, ContentMirror, ContentMirrorError as Error,
    ContentObservation, ScopedContentStamp,
};
use crate::unified_tenant_tree::UnifiedTenantRelationObservation;
use astral_types::unified_authorization::AuthorizationId;

impl ContentMirror {
    /// Read complete active paths from one local root. The returned relation
    /// does not authenticate its image, target owner, writers or trusted time.
    pub fn observe_tenant_relation_scope(
        &self,
        original: ContentObservation,
        actor: AuthorizationId,
        target: AuthorizationId,
        deadline: Instant,
    ) -> Result<(UnifiedTenantRelationObservation, ScopedContentStamp), Error> {
        if Instant::now() >= deadline {
            return Err(Error::Timeout);
        }
        let image = original.image().ok_or(Error::Changed)?;
        let generation = image
            .policy_index
            .as_ref()
            .and_then(|index| index.tenant_tree_generation)
            .ok_or(Error::Changed)?;
        let (observation, keys) = super::core_relations::read_tenant_relation(
            image, actor, target, generation, deadline,
        )?;
        let mut rows: Vec<_> = keys.into_iter().map(|key| (F::Tenants, key)).collect();
        rows.push((F::TenantTreeHead, vec![1]));
        let groups = [(C::TenantTree, [1; 16])];
        let mut stamp = self.observe_scoped_content(original, &rows, &groups)?;
        stamp.limit_deadline(deadline);
        if !self.scoped_content_is_current(&stamp) {
            return Err(Error::Changed);
        }
        Ok((observation, stamp))
    }
}
