//! Local publication-head candidates and their invalidation scopes.
use std::{collections::BTreeSet, time::Instant};

use super::{
    ContentCollection as C, ContentFamily as F, ContentMirror, ContentMirrorError as Error,
    ContentObservation, ScopedContentStamp,
};
use astral_types::unified_authorization::{
    PublicationBoundary, PublicationScope, PublicationScopeKind,
};

impl ContentMirror {
    /// Decode exact head bytes from one image. These are unverified claims:
    /// signed governance, ledger, chain provenance and writer coverage remain
    /// separate. The stamp tracks all represented rows in each scope's chain.
    pub fn observe_publication_scopes(
        &self,
        original: ContentObservation,
        scopes: &[PublicationScope],
        deadline: Instant,
    ) -> Result<(Vec<PublicationBoundary>, ScopedContentStamp), Error> {
        if scopes.is_empty() || scopes.len() > 64 {
            return Err(Error::Invalid);
        }
        if Instant::now() >= deadline {
            return Err(Error::Timeout);
        }
        let image = original.image().ok_or(Error::Changed)?;
        let mut rows = BTreeSet::new();
        let mut groups = BTreeSet::new();
        let mut heads = Vec::with_capacity(scopes.len());
        for scope in scopes {
            if Instant::now() >= deadline {
                return Err(Error::Timeout);
            }
            let (head, key) = super::core_relations::read_publication_head(image, *scope)?;
            let kind = match scope.kind {
                PublicationScopeKind::CardBindings => C::CardPublication,
                PublicationScopeKind::SharedRuleSet => C::RuleSetPublication,
            };
            if !rows.insert((F::PublicationHeads, key))
                || !groups.insert((kind, *scope.aggregate_id.as_bytes()))
            {
                return Err(Error::Invalid);
            }
            heads.push(head);
        }
        let rows: Vec<_> = rows.into_iter().collect();
        let groups: Vec<_> = groups.into_iter().collect();
        let mut stamp = self.observe_scoped_content(original, &rows, &groups)?;
        stamp.limit_deadline(deadline);
        if !self.scoped_content_is_current(&stamp) {
            return Err(Error::Changed);
        }
        Ok((heads, stamp))
    }
}
