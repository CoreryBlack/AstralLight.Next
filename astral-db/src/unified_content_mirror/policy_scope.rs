//! Derive a bounded, deny-only local read set from the actual policy capture.
use super::{
    compare_policy_snapshot_content, ContentCollection as C, ContentFamily as F, ContentMirror,
    ContentMirrorError as Error, ContentObservation, LocalIdentityCandidate, ScopedContentStamp,
};
use crate::unified_candidate::CaptureCoverage;
use crate::unified_session_candidate::SessionDependencyCandidate;
use crate::unified_snapshot::UnifiedSnapshotCandidate;
use astral_types::unified_authorization::{
    AuthorizationId, BindingRecord, CandidateIdentity, PublicationScopeKind,
};
use policy_engine::{
    unified_rules::{CandidateTokenSession, TargetDependency},
    UnifiedPolicyRequest,
};
use std::{collections::BTreeSet, num::NonZeroU64, sync::Arc, time::Instant};

fn bounded(rows: &BTreeSet<(F, Vec<u8>)>, groups: &BTreeSet<(C, [u8; 16])>) -> Result<(), Error> {
    if rows.len().saturating_add(groups.len()) > 16_384 {
        Err(Error::Capacity)
    } else {
        Ok(())
    }
}

/// A local binding collection is never a complete policy or authorization.
pub struct LocalBindingCandidates {
    pub bindings: Vec<BindingRecord>,
    pub coverage: CaptureCoverage,
}

/// A pinned local registry candidate; it is not an authorization decision.
pub struct LocalRegistryCandidate {
    pub registry: Arc<astral_types::unified_authorization::RegistrySnapshot>,
    pub tenant_tree_generation: Option<NonZeroU64>,
    pub coverage: CaptureCoverage,
}

impl ContentMirror {
    /// Observe the prebuilt registry without cloning its complete contents.
    /// Pins must come from the independently configured owner. When requested,
    /// the tenant-tree head and collection are included in the same stamp.
    /// This does not prove writer continuity, target ownership or permission.
    pub fn observe_registry_scope(
        &self,
        original: ContentObservation,
        expected_generation: NonZeroU64,
        expected_hash: [u8; 32],
        include_tenant_tree: bool,
        deadline: Instant,
    ) -> Result<(LocalRegistryCandidate, ScopedContentStamp), Error> {
        if expected_generation.get() == u64::MAX || expected_hash == [0; 32] {
            return Err(Error::Invalid);
        }
        if Instant::now() >= deadline {
            return Err(Error::Timeout);
        }
        let image = original.image().ok_or(Error::Changed)?;
        let index = image.policy_index.as_ref().ok_or(Error::Changed)?;
        let registry = Arc::clone(index.registry.as_ref().ok_or(Error::Changed)?);
        if registry.generation() != expected_generation || registry.content_hash() != &expected_hash
        {
            return Err(Error::Changed);
        }
        let mut rows = vec![(F::RegistryHead, vec![1])];
        let mut groups = vec![(C::Registry, [1; 16])];
        let tenant_tree_generation = if include_tenant_tree {
            rows.push((F::TenantTreeHead, vec![1]));
            groups.push((C::TenantTree, [1; 16]));
            Some(index.tenant_tree_generation.ok_or(Error::Changed)?)
        } else {
            None
        };
        let mut stamp = self.observe_scoped_content(original, &rows, &groups)?;
        stamp.limit_deadline(deadline);
        if !self.scoped_content_is_current(&stamp) {
            return Err(Error::Changed);
        }
        Ok((
            LocalRegistryCandidate {
                registry,
                tenant_tree_generation,
                coverage: CaptureCoverage::Unknown,
            },
            stamp,
        ))
    }

    /// Read one card's binding collection from the local immutable index. The
    /// collection stamp detects insertions, removals and updates in the
    /// published mirror. Callers must separately verify card ownership,
    /// trusted time, confirmations, rules, writer continuity and request fence.
    pub fn observe_binding_scope(
        &self,
        original: ContentObservation,
        card: AuthorizationId,
        observed_at: i64,
        max_bindings: usize,
        deadline: Instant,
    ) -> Result<(LocalBindingCandidates, ScopedContentStamp), Error> {
        if card.as_bytes() == &[0; 16] || observed_at <= 0 || !(1..=4096).contains(&max_bindings) {
            return Err(Error::Invalid);
        }
        if Instant::now() >= deadline {
            return Err(Error::Timeout);
        }
        let image = original.image().ok_or(Error::Changed)?;
        let index = image.policy_index.as_ref().ok_or(Error::Changed)?;
        let ids =
            super::policy_index::binding_ids(index, card.as_bytes()).ok_or(Error::Capacity)?;
        let mut bindings = Vec::new();
        let mut rows = Vec::with_capacity(ids.len());
        for id in ids {
            if Instant::now() >= deadline {
                return Err(Error::Timeout);
            }
            let candidate = super::core_relations::read_policy_binding(image, id, deadline)
                .map_err(|_| Error::Changed)?;
            if candidate.user_card_id != card {
                return Err(Error::Changed);
            }
            rows.push((F::Bindings, id.to_vec()));
            match candidate.removal {
                None => {
                    if bindings.len() >= max_bindings {
                        return Err(Error::Capacity);
                    }
                    bindings.push(candidate);
                }
                Some(value) if value.is_effective_at(observed_at) => {}
                Some(_) => return Err(Error::Changed),
            }
        }
        let groups = [(C::CardBindings, *card.as_bytes())];
        let mut stamp = self.observe_scoped_content(original, &rows, &groups)?;
        stamp.limit_deadline(deadline);
        if !self.scoped_content_is_current(&stamp) {
            return Err(Error::Changed);
        }
        Ok((
            LocalBindingCandidates {
                bindings,
                coverage: CaptureCoverage::Unknown,
            },
            stamp,
        ))
    }

    /// Read the represented identity/card/tenant records from one local image
    /// and retain exact row revisions. This is not a policy or source proof;
    /// writer continuity, trusted time and request fencing remain separate.
    pub fn observe_identity_scope(
        &self,
        original: ContentObservation,
        identity: CandidateIdentity,
        deadline: Instant,
    ) -> Result<(LocalIdentityCandidate, ScopedContentStamp), Error> {
        if Instant::now() >= deadline {
            return Err(Error::Timeout);
        }
        let image = original.image().ok_or(Error::Changed)?;
        let candidate = super::core_relations::read_policy_identity_candidate(image, identity)
            .map_err(|_| Error::Changed)?;
        let rows = [
            (F::Users, identity.user_id.as_bytes().to_vec()),
            (
                F::IdentityCards,
                identity.identity_card_id.as_bytes().to_vec(),
            ),
            (F::UserCards, identity.user_card_id.as_bytes().to_vec()),
            (F::Tenants, identity.tenant_id.as_bytes().to_vec()),
        ];
        let mut stamp = self.observe_scoped_content(original, &rows, &[])?;
        stamp.limit_deadline(deadline);
        if !self.scoped_content_is_current(&stamp) {
            return Err(Error::Changed);
        }
        Ok((candidate, stamp))
    }

    /// Read the represented session dependencies from one immutable image and
    /// retain exact row revisions for later invalidation checks. The caller
    /// supplies verified transport and a trusted-time observation and must
    /// independently maintain writer continuity and the request fence. Neither
    /// this result nor its scoped stamp grants authority or proves full policy
    /// coverage. The caller must conservatively bound `deadline` using the
    /// trusted clock, all returned expiry boundaries and the request lifetime;
    /// this function cannot validate the relationship between those clocks.
    pub fn observe_session_scope(
        &self,
        original: ContentObservation,
        identity: CandidateIdentity,
        token: CandidateTokenSession,
        observed_at: i64,
        deadline: Instant,
    ) -> Result<(SessionDependencyCandidate, ScopedContentStamp), Error> {
        if Instant::now() >= deadline {
            return Err(Error::Timeout);
        }
        let image = original.image().ok_or(Error::Changed)?;
        let (session, credential) = super::core_relations::read_policy_session_candidate(
            image,
            identity,
            token,
            observed_at,
        )
        .map_err(|_| Error::Changed)?;
        let binding = token.binding;
        let rows = [
            (F::Sessions, binding.session_id.as_bytes().to_vec()),
            (F::SessionFamilies, binding.family_id.as_bytes().to_vec()),
            (F::AccessTokenStates, binding.token_id.as_bytes().to_vec()),
            (F::CredentialStates, credential.to_vec()),
        ];
        let mut stamp = self.observe_scoped_content(original, &rows, &[])?;
        stamp.limit_deadline(deadline);
        if !self.scoped_content_is_current(&stamp) {
            return Err(Error::Changed);
        }
        Ok((session, stamp))
    }

    /// Build all represented identity, session, binding, rule, registry and
    /// publication dependencies from the validated snapshot. This is still a
    /// deny-only observation: external target owners, omitted facts, writer
    /// completeness and final commit gates remain separate responsibilities.
    pub fn observe_policy_scope(
        &self,
        original: ContentObservation,
        snapshot: &UnifiedSnapshotCandidate,
        request: &UnifiedPolicyRequest,
        deadline: Instant,
    ) -> Result<ScopedContentStamp, Error> {
        let image = original.image().ok_or(Error::Changed)?;
        if request.identity() != snapshot.source().requested {
            return Err(Error::Invalid);
        }
        compare_policy_snapshot_content(image, snapshot, request, deadline)
            .map_err(|_| Error::Changed)?;
        let source = snapshot.source();
        let identity = source.requested;
        let mut rows = BTreeSet::new();
        let mut groups = BTreeSet::new();
        for (family, id) in [
            (F::Users, identity.user_id),
            (F::IdentityCards, identity.identity_card_id),
            (F::UserCards, identity.user_card_id),
            (F::Tenants, identity.tenant_id),
        ] {
            rows.insert((family, id.as_bytes().to_vec()));
        }
        rows.insert((F::RegistryHead, vec![1]));
        rows.insert((F::TenantTreeHead, vec![1]));
        groups.insert((C::Registry, [1; 16]));
        if request.target_dependency() != &TargetDependency::TypeOnly {
            groups.insert((C::TenantTree, [1; 16]));
        }
        let session = snapshot.session().dependency.token.binding;
        rows.insert((F::Sessions, session.session_id.as_bytes().to_vec()));
        rows.insert((F::SessionFamilies, session.family_id.as_bytes().to_vec()));
        rows.insert((F::AccessTokenStates, session.token_id.as_bytes().to_vec()));
        let encoded = image
            .get(F::Sessions, session.session_id.as_bytes())
            .ok_or(Error::Changed)?;
        let credential = encoded.get(82..98).ok_or(Error::Changed)?;
        if credential == [0; 16] {
            return Err(Error::Changed);
        }
        rows.insert((F::CredentialStates, credential.to_vec()));
        groups.insert((C::CardBindings, *identity.user_card_id.as_bytes()));
        for binding in &source.bindings {
            if Instant::now() >= deadline {
                return Err(Error::Timeout);
            }
            rows.insert((F::Bindings, binding.binding_id.as_bytes().to_vec()));
            groups.insert((C::BindingConfirmations, *binding.binding_id.as_bytes()));
            for confirmation in source
                .rules
                .binding_confirmations
                .get(&binding.binding_id)
                .ok_or(Error::Changed)?
            {
                rows.insert((
                    F::BindingConfirmations,
                    confirmation.confirmation_id.as_bytes().to_vec(),
                ));
                bounded(&rows, &groups)?;
            }
            bounded(&rows, &groups)?;
        }
        for (id, captured) in &source.rules.rule_sets {
            if Instant::now() >= deadline {
                return Err(Error::Timeout);
            }
            let rule = captured.rule_set.as_ref().ok_or(Error::Changed)?;
            rows.insert((F::RuleSets, id.as_bytes().to_vec()));
            let mut version_key = id.as_bytes().to_vec();
            version_key.extend_from_slice(&(rule.current_version.len() as u32).to_be_bytes());
            version_key.extend_from_slice(&rule.current_version);
            rows.insert((F::RuleSetVersions, version_key));
            groups.insert((C::RuleSetConfirmations, *id.as_bytes()));
            for confirmation in &captured.change_confirmations {
                rows.insert((
                    F::RuleSetConfirmations,
                    confirmation.confirmation_id.as_bytes().to_vec(),
                ));
                bounded(&rows, &groups)?;
            }
            bounded(&rows, &groups)?;
        }
        for chain in snapshot.publications() {
            let scope = chain.head().scope;
            let kind = match scope.kind {
                PublicationScopeKind::CardBindings => C::CardPublication,
                PublicationScopeKind::SharedRuleSet => C::RuleSetPublication,
            };
            groups.insert((kind, *scope.aggregate_id.as_bytes()));
            let mut key = scope.tenant_id.as_bytes().to_vec();
            key.push(match scope.kind {
                PublicationScopeKind::CardBindings => 1,
                PublicationScopeKind::SharedRuleSet => 2,
            });
            key.extend_from_slice(scope.aggregate_id.as_bytes());
            rows.insert((F::PublicationHeads, key));
            bounded(&rows, &groups)?;
        }
        if Instant::now() >= deadline {
            return Err(Error::Timeout);
        }
        let rows: Vec<_> = rows.into_iter().collect();
        let groups: Vec<_> = groups.into_iter().collect();
        let mut stamp = self.observe_scoped_content(original, &rows, &groups)?;
        stamp.limit_deadline(deadline);
        if Instant::now() >= deadline {
            return Err(Error::Timeout);
        }
        Ok(stamp)
    }
}
