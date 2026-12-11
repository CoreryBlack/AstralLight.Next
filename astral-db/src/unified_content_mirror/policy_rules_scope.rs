//! Bounded local rule candidates with explicit scoped invalidation.
use std::time::Instant;

use super::{
    ContentCollection, ContentFamily, ContentMirror, ContentMirrorError as Error,
    ContentObservation, ScopedContentStamp,
};
use crate::unified_candidate::{CaptureCoverage, SourceRulesCapture};
use astral_types::unified_authorization::{AuthorizationId, BindingRecord};

/// Per-request bounds, in addition to the mirror's global bounds.
#[derive(Clone, Copy)]
pub struct LocalRulesReadLimits {
    max_bindings: usize,
    max_sets: usize,
    max_variable_bytes: usize,
}
impl LocalRulesReadLimits {
    pub fn new(
        max_bindings: usize,
        max_sets: usize,
        max_variable_bytes: usize,
    ) -> Result<Self, Error> {
        if !(1..=4096).contains(&max_bindings)
            || !(1..=64).contains(&max_sets)
            || !(1..=64 * 1024 * 1024).contains(&max_variable_bytes)
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            max_bindings,
            max_sets,
            max_variable_bytes,
        })
    }
}

/// Unverified rows only. Their signatures, publication, complete deployment
/// coverage and request-lifetime authority remain separate requirements.
pub struct LocalRulesCandidate {
    pub bindings: Vec<BindingRecord>,
    pub rules: SourceRulesCapture,
    pub coverage: CaptureCoverage,
}

impl ContentMirror {
    /// Decode one card's bindings, confirmations and current rule-set rows
    /// from one local root. No database lock is acquired. The returned stamp
    /// tracks represented rows and collections but cannot detect a source
    /// writer that bypasses publication or prove authority or trusted time.
    pub fn observe_rules_scope(
        &self,
        original: ContentObservation,
        tenant: AuthorizationId,
        card: AuthorizationId,
        observed_at: i64,
        limits: LocalRulesReadLimits,
        deadline: Instant,
    ) -> Result<(LocalRulesCandidate, ScopedContentStamp), Error> {
        if tenant.as_bytes() == &[0; 16] {
            return Err(Error::Invalid);
        }
        let (binding_candidates, binding_stamp) = self.observe_binding_scope(
            original.clone(),
            card,
            observed_at,
            limits.max_bindings,
            deadline,
        )?;
        let image = original.image().ok_or(Error::Changed)?;
        let mut read = super::core_relations::read_policy_rules(
            image,
            tenant,
            &binding_candidates.bindings,
            limits.max_sets,
            limits.max_variable_bytes,
            deadline,
        )?;
        read.groups
            .insert((ContentCollection::CardBindings, *card.as_bytes()));
        for binding in &binding_candidates.bindings {
            read.rows.insert((
                ContentFamily::Bindings,
                binding.binding_id.as_bytes().to_vec(),
            ));
        }
        let rows: Vec<_> = read.rows.into_iter().collect();
        let groups: Vec<_> = read.groups.into_iter().collect();
        let mut stamp = self.observe_scoped_content(original, &rows, &groups)?;
        stamp.limit_deadline(deadline);
        if !self.scoped_content_is_current(&binding_stamp)
            || !self.scoped_content_is_current(&stamp)
        {
            return Err(Error::Changed);
        }
        Ok((
            LocalRulesCandidate {
                bindings: binding_candidates.bindings,
                rules: read.rules,
                coverage: CaptureCoverage::Unknown,
            },
            stamp,
        ))
    }
}
