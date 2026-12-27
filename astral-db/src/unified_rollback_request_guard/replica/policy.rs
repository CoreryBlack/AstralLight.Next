//! Convert only relationships reachable from the requested card. No credential
//! bytes, SQL handle or session-specific grant is stored in the graph.
use super::{CapturedReplica, ReplicaError, State};
use crate::unified_candidate::{
    CandidateSourceGenerations, CaptureCoverage, CardCandidateCapture, RuleSetCandidateCapture,
    SourceRulesCapture,
};
use astral_types::unified_authorization::{
    AuthorizationId as Id, BindingConfirmationRecord, BindingRecord, CandidateIdentity,
    IdentityCardRecord, LifecycleState, Removal, RuleSetChangeConfirmationRecord, RuleSetRecord,
    RuleSetState, RuleSetVersionRecord, TenantRecord, UserCardRecord, UserCardState, UserRecord,
    ValidityWindow,
};
use std::{collections::BTreeMap, num::NonZeroU64};
use ReplicaError::Incomplete;

type SdkIdentityFacts = (u64, bool, bool, Option<i64>, Option<i64>);

fn window(from: Option<i64>, until: Option<i64>) -> Option<ValidityWindow> {
    ValidityWindow::normalize_optional(Some(ValidityWindow { from, until }))
}
fn removal(at: Option<i64>, actor: Option<[u8; 16]>) -> Result<Option<Removal>, ReplicaError> {
    match (at, actor) {
        (None, None) => Ok(None),
        (Some(removed_at), Some(user)) => {
            let r = Removal {
                removed_at,
                removed_by: Id::from_bytes(user),
            };
            r.is_valid().then_some(Some(r)).ok_or(Incomplete)
        }
        _ => Err(Incomplete),
    }
}
impl CapturedReplica {
    fn lifecycle_at(&self, kind: u8, id: Id) -> Result<State, ReplicaError> {
        self.lifecycle
            .get(&(kind, *id.as_bytes()))
            .copied()
            .ok_or(Incomplete)
    }

    pub fn tree_generation(&self) -> NonZeroU64 {
        self.tree
    }

    pub fn tenant_path_hash(&self, tenant: Id) -> Result<[u8; 32], ReplicaError> {
        Ok(*self.tenant_relation(tenant, tenant)?.path_hash())
    }
    pub(crate) fn tenant_relation(
        &self,
        actor: Id,
        target: Id,
    ) -> Result<crate::unified_tenant_tree::UnifiedTenantRelationObservation, ReplicaError> {
        let a = self.path(actor)?;
        let b = if actor == target {
            &a
        } else {
            &self.path(target)?
        };
        crate::unified_tenant_tree::observation_from_paths(actor, target, self.tree, &a, b)
            .map_err(|_| Incomplete)
    }
    pub(crate) fn path(&self, tenant: Id) -> Result<Vec<(Id, Option<Id>)>, ReplicaError> {
        let mut path = Vec::new();
        let mut current = Some(tenant);
        while let Some(id) = current {
            if path.len() >= self.lifecycle.len() || !self.lifecycle_at(3, id)?.active {
                return Err(Incomplete);
            }
            current = self
                .relations
                .objects()
                .tenant(*id.as_bytes())
                .ok_or(Incomplete)?
                .parent_tenant_id
                .map(Id::from_bytes);
            path.push((id, current));
        }
        Ok(path)
    }
    pub(crate) fn sdk_identity(
        &self,
        user: Id,
        card: Id,
    ) -> Result<SdkIdentityFacts, ReplicaError> {
        let row = self
            .relations
            .objects()
            .identity_for_user(*user.as_bytes())
            .ok_or(Incomplete)?;
        if row.identity_card_id != *card.as_bytes() {
            return Err(Incomplete);
        }
        let person = self.lifecycle_at(1, user)?;
        let identity = self.lifecycle_at(2, card)?;
        Ok((
            identity.generation,
            person.active,
            identity.active,
            identity.start,
            identity.end,
        ))
    }

    pub fn rule_set(&self, owner: Id, id: Id) -> Result<RuleSetCandidateCapture, ReplicaError> {
        let graph = self.relations.objects();
        let key = *id.as_bytes();
        let set = graph.rule_set(key).ok_or(Incomplete)?;
        if set.owner_tenant_id != *owner.as_bytes() {
            return Err(Incomplete);
        }
        let state = self.lifecycle_at(5, id)?;
        let current = graph
            .selected_version(key)
            .map_err(|_| Incomplete)?
            .ok_or(Incomplete)?;
        let mut changes = Vec::new();
        for c in graph.change_confirmations(key).map_err(|_| Incomplete)? {
            changes.push(RuleSetChangeConfirmationRecord {
                confirmation_id: Id::from_bytes(c.confirmation_id),
                rule_set_id: id,
                version: c.version_bytes.clone(),
                confirmer_user_id: Id::from_bytes(c.confirmer_user_id),
                affected_scope: c.affected_scope_bytes.clone(),
                operation_id: c.operation_id.clone(),
                confirmed_at: c.confirmed_at_bytes.clone(),
                revocation: removal(c.revoked_at, c.revoked_by)?,
            });
        }
        changes.sort_by_key(|c| c.confirmation_id);
        Ok(RuleSetCandidateCapture {
            rule_set: Some(RuleSetRecord {
                rule_set_id: id,
                owner_tenant_id: owner,
                current_version: set.current_version_bytes.clone(),
                state: if state.active {
                    RuleSetState::Active
                } else {
                    RuleSetState::Retired
                },
            }),
            generation: NonZeroU64::new(state.generation),
            current_version: Some(RuleSetVersionRecord {
                rule_set_id: id,
                version: current.version_bytes.clone(),
                content: current.content_bytes.clone(),
                timestamp: current.timestamp_bytes.clone(),
                hash_input: current.hash_input_bytes.clone(),
                hash: current.hash_bytes.clone(),
            }),
            metadata: None,
            change_confirmations: changes,
        })
    }

    /// Point-in-time view. Callers must still verify published scope heads,
    /// session dependencies, the registry pin, and the final read fence.
    pub fn card_source(
        &self,
        requested: CandidateIdentity,
        now: i64,
    ) -> Result<CardCandidateCapture, ReplicaError> {
        let CandidateIdentity {
            user_id,
            identity_card_id,
            user_card_id,
            tenant_id,
        } = requested;
        if now <= 0
            || !self.active_subject(
                *user_id.as_bytes(),
                *identity_card_id.as_bytes(),
                *tenant_id.as_bytes(),
                *user_card_id.as_bytes(),
                now,
            )
        {
            return Err(Incomplete);
        }
        self.card_records(requested, now)
    }
    fn card_records(
        &self,
        requested: CandidateIdentity,
        now: i64,
    ) -> Result<CardCandidateCapture, ReplicaError> {
        let CandidateIdentity {
            user_id,
            identity_card_id,
            user_card_id,
            tenant_id,
        } = requested;
        let graph = self.relations.objects();
        let identity = self.lifecycle_at(2, identity_card_id)?;
        let card = self.lifecycle_at(4, user_card_id)?;
        let tenant = graph.tenant(*tenant_id.as_bytes()).ok_or(Incomplete)?;
        let context = graph
            .card_candidate(*user_card_id.as_bytes())
            .map_err(|_| Incomplete)?;
        let mut bindings = Vec::new();
        let mut rules = SourceRulesCapture {
            binding_confirmations: BTreeMap::new(),
            rule_sets: BTreeMap::new(),
        };
        for b in context.bindings {
            if let Some(r) = removal(b.removed_at, b.removed_by)? {
                if !r.is_effective_at(now) {
                    return Err(Incomplete);
                }
                continue;
            }
            let binding_id = Id::from_bytes(b.binding_id);
            let rule_set_id = Id::from_bytes(b.rule_set_id);
            bindings.push(BindingRecord {
                binding_id,
                user_card_id,
                rule_set_id,
                layer: b.binding_layer,
                validity: window(b.valid_from, b.valid_until),
                owner_scope: b.owner_scope,
                tenant_scope: b.tenant_scope,
                removal: None,
            });
            let mut confirmations = Vec::new();
            for c in graph
                .binding_confirmations(b.binding_id)
                .map_err(|_| Incomplete)?
            {
                confirmations.push(BindingConfirmationRecord {
                    confirmation_id: Id::from_bytes(c.confirmation_id),
                    binding_id,
                    rule_set_id: Id::from_bytes(c.rule_set_id),
                    observed_version: c.version_bytes.clone(),
                    confirmer_user_id: Id::from_bytes(c.confirmer_user_id),
                    scope: c.scope_bytes.clone(),
                    operation_id: c.operation_id.clone(),
                    confirmed_at: c.confirmed_at_bytes.clone(),
                    revocation: removal(c.revoked_at, c.revoked_by)?,
                });
            }
            confirmations.sort_by_key(|c| c.confirmation_id);
            rules
                .binding_confirmations
                .insert(binding_id, confirmations);
            rules
                .rule_sets
                .insert(rule_set_id, self.rule_set(tenant_id, rule_set_id)?);
        }
        bindings.sort_by_key(|b| b.binding_id);
        Ok(CardCandidateCapture {
            observed_at: now,
            requested,
            user: Some(UserRecord {
                user_id,
                state: LifecycleState::Active,
            }),
            identity_card: Some(IdentityCardRecord {
                user_id,
                identity_card_id,
                state: LifecycleState::Active,
                validity: window(identity.start, identity.end),
            }),
            user_card: Some(UserCardRecord {
                user_id,
                user_card_id,
                tenant_id,
                state: if card.active {
                    UserCardState::Active
                } else if card.revoked {
                    UserCardState::Revoked
                } else {
                    UserCardState::Disabled
                },
                validity: window(card.start, card.end),
            }),
            tenant: Some(TenantRecord {
                tenant_id,
                parent_tenant_id: tenant.parent_tenant_id.map(Id::from_bytes),
                state: LifecycleState::Active,
            }),
            bindings,
            rules,
            registry: Some(self.registry.clone()),
            coverage: CaptureCoverage::Unknown,
            generations: CandidateSourceGenerations {
                identity: NonZeroU64::new(identity.generation),
                binding_set: NonZeroU64::new(card.generation),
                registry: Some(self.registry.generation()),
                tenant_tree: Some(self.tree),
            },
        })
    }
}

use crate::{
    unified_candidate::PublishedRuleSetDetail,
    unified_governance_admission::UnifiedGovernanceAdmissionVerifier,
    unified_publication::{current_heads, verify_current_scope, PublicationReadBudget},
};
use astral_types::unified_authorization::{
    PublicationBootstrapAnchor, PublicationBoundary, PublicationScope, PublicationScopeKind as Kind,
};

#[derive(Clone)]
pub struct PublishedReplica {
    pub(crate) root: std::sync::Arc<CapturedReplica>,
    // Seconds on the writer at verification, never an authorization clock.
    // Keep the strongest observation across shared, unchanged branches.
    verification_floor: i64,
    accounts: transition::CredentialDirectory,
    publications: astral_authorization_root::memory_v1_digest::DigestIndex,
    // Only the publication covered by this exact root. Never inherit a
    // previous proposal's admission while deriving a successor.
    admission: Option<crate::unified_governance_ledger::BatchLedgerHeader>,
    pub(crate) cards: im::OrdMap<(Id, Id), PublicationBoundary>,
    pub(crate) sets: im::OrdMap<(Id, Id), PublicationBoundary>,
    // These commitments and parsed versions belong to this exact immutable
    // root. They are verified once during publication, never from a request.
    pub(crate) source_hashes: im::OrdMap<(Id, Id), [u8; 32]>,
    pub(crate) tenant_paths: im::OrdMap<Id, [u8; 32]>,
    pub(crate) versions:
        im::OrdMap<Id, astral_types::unified_authorization::IntegrityCheckedRuleSetVersion>,
    pub(crate) details: im::OrdMap<(Id, Id), std::sync::Arc<PublishedRuleSetDetail>>,
}
#[path = "checkpoint.rs"]
mod checkpoint;
#[path = "rule_set_nomination.rs"]
mod rule_set_nomination;
#[path = "transition.rs"]
pub(super) mod transition;
impl PublishedReplica {
    /// The caller must match this local checkpoint against the independently
    /// committed activation. Re-indexing never issues a new publication.
    pub fn rebuild_checkpoint(&self, probe: fn() -> Option<usize>) -> Result<Self, ReplicaError> {
        let mut image = self.clone();
        image.root = std::sync::Arc::new(self.root.rebuild(probe)?);
        Ok(image)
    }
    /// A local publication condition, excluded from the logical root digest.
    /// Observers on different nodes can verify the same root at different times.
    pub fn verified_admission(
        &self,
    ) -> Option<&crate::unified_governance_ledger::BatchLedgerHeader> {
        self.admission.as_ref()
    }
    pub fn verification_floor(&self) -> i64 {
        self.verification_floor
    }

    pub fn matches_publication(
        &self,
        item: &crate::unified_atomic_commit::AtomicScopeCurrentObservation,
    ) -> bool {
        let scope = item.scope();
        let index = match scope.kind {
            Kind::SharedRuleSet => &self.sets,
            Kind::CardBindings => &self.cards,
        };
        index
            .get(&(scope.tenant_id, scope.aggregate_id))
            .is_some_and(|h| {
                h.scope == scope
                    && h.source_generation.get() == item.generation()
                    && h.publication_revision.get() == item.publication_revision()
                    && h.commitment_hash == *item.commitment_hash()
                    && h.artifact_hash == *item.artifact_hash()
            })
    }
    /// Only expose a card with an exact tenant and published generation.
    pub fn card_detail(
        &self,
        tenant: Id,
        card: Id,
    ) -> Option<crate::unified_candidate::UserCardDetailCandidate> {
        let row = self.root.relations.objects().user_card(*card.as_bytes())?;
        let lifecycle = self.root.lifecycle.get(&(4, *card.as_bytes()))?;
        let boundary = self.cards.get(&(tenant, card))?;
        if row.tenant_id != *tenant.as_bytes()
            || row.user_id == [0; 16]
            || boundary.source_generation.get() != lifecycle.generation
        {
            return None;
        }
        Some(crate::unified_candidate::UserCardDetailCandidate {
            user_card_id: card,
            user_id: Id::from_bytes(row.user_id),
            tenant_id: tenant,
            state: if lifecycle.revoked {
                UserCardState::Revoked
            } else if lifecycle.active {
                UserCardState::Active
            } else {
                UserCardState::Disabled
            },
            binding_set_generation: boundary.source_generation,
            validity: window(lifecycle.start, lifecycle.end),
        })
    }
    pub fn page_ids(&self, tenant: Id, after: Option<Id>) -> Vec<Id> {
        use std::ops::Bound::{Excluded, Included};
        let start = after.map_or(Included((tenant, Id::from_bytes([0; 16]))), |cursor| {
            Excluded((tenant, cursor))
        });
        self.sets
            .range((start, Included((tenant, Id::from_bytes([255; 16])))))
            .take(8)
            .map(|((_, id), _)| *id)
            .collect()
    }
    pub fn shared_root(&self) -> std::sync::Arc<CapturedReplica> {
        self.root.clone()
    }
    pub fn root(&self) -> &CapturedReplica {
        &self.root
    }
    pub fn detail(
        &self,
        tenant: Id,
        id: Id,
        now: i64,
    ) -> Result<PublishedRuleSetDetail, ReplicaError> {
        self.details
            .get(&(tenant, id))
            .ok_or(Incomplete)?
            .at(now)
            .map_err(|_| Incomplete)
    }
}

impl CapturedReplica {
    pub fn registry(&self) -> &astral_types::unified_authorization::RegistrySnapshot {
        &self.registry
    }
    pub fn scopes(&self) -> Result<Vec<PublicationScope>, ReplicaError> {
        self.scopes_for(self.lifecycle.keys())
    }

    pub fn publication_changes(&self) -> Result<Vec<PublicationScope>, ReplicaError> {
        match &self.affected {
            Some(keys) => self.scopes_for(keys.iter()),
            None => self.scopes(),
        }
    }
    fn scopes_for<'a>(
        &self,
        keys: impl Iterator<Item = &'a (u8, [u8; 16])>,
    ) -> Result<Vec<PublicationScope>, ReplicaError> {
        let graph = self.relations.objects();
        let mut scopes = Vec::new();
        for &(kind, id) in keys {
            let (kind, tenant) = match kind {
                4 => (
                    Kind::CardBindings,
                    graph.user_card(id).ok_or(Incomplete)?.tenant_id,
                ),
                5 => (
                    Kind::SharedRuleSet,
                    graph.rule_set(id).ok_or(Incomplete)?.owner_tenant_id,
                ),
                _ => continue,
            };
            scopes.push(PublicationScope {
                kind,
                tenant_id: Id::from_bytes(tenant),
                aggregate_id: Id::from_bytes(id),
            });
        }
        Ok(scopes)
    }
}

impl super::UnifiedRollbackRequestGuard {
    pub async fn verify_replica_publications(
        &self,
        root: std::sync::Arc<CapturedReplica>,
        previous: Option<&PublishedReplica>,
        database: &crate::UnifiedDatabaseAuthority,
        anchors: &[PublicationBootstrapAnchor],
        verifier: &UnifiedGovernanceAdmissionVerifier,
        timeout: std::time::Duration,
    ) -> Result<PublishedReplica, ReplicaError> {
        super::ReplicaSource::Witnessed(self)
            .publish(root, previous, database, anchors, verifier, timeout)
            .await
    }
}
#[cfg(feature = "test-support")]
impl PublishedReplica {
    pub async fn fixture(
        pool: &sqlx::MySqlPool,
        database: &crate::UnifiedDatabaseAuthority,
        anchors: &[PublicationBootstrapAnchor],
        verifier: &UnifiedGovernanceAdmissionVerifier,
        timeout: std::time::Duration,
    ) -> Result<Self, ReplicaError> {
        let source = super::ReplicaSource::Fixture(pool);
        let candidate = source
            .capture(
                super::CaptureBudget {
                    max_rows: 10000,
                    max_bytes: 16 * 1024 * 1024,
                },
                || Some(256 * 1024 * 1024),
                timeout,
            )
            .await?;
        let ordered = candidate
            .scopes()?
            .into_iter()
            .map(|s| {
                anchors
                    .iter()
                    .find(|a| a.scope() == s)
                    .cloned()
                    .ok_or(Incomplete)
            })
            .collect::<Result<Vec<_>, _>>()?;
        source
            .publish(
                std::sync::Arc::new(candidate),
                None,
                database,
                &ordered,
                verifier,
                timeout,
            )
            .await
    }
}
impl super::ReplicaSource<'_> {
    async fn publish(
        &self,
        root: std::sync::Arc<CapturedReplica>,
        previous: Option<&PublishedReplica>,
        database: &crate::UnifiedDatabaseAuthority,
        anchors: &[PublicationBootstrapAnchor],
        verifier: &UnifiedGovernanceAdmissionVerifier,
        timeout: std::time::Duration,
    ) -> Result<PublishedReplica, ReplicaError> {
        let scopes = root.publication_changes()?;
        if scopes.len() != anchors.len() || scopes.iter().zip(anchors).any(|(s, a)| *s != a.scope())
        {
            return Err(Incomplete);
        }
        // A rebuild never adopts old indexes. Only a HAMT successor of this
        // exact root can share verified derivations. Recheck the witnessed head
        // and every changed aggregate, including dependent cards.
        let base = previous.filter(|old| {
            root.parent
                .as_ref()
                .is_some_and(|parent| std::sync::Arc::ptr_eq(parent, &old.root.identity))
        });
        if root.affected.is_some() && base.is_none() {
            return Err(Incomplete);
        }
        let mut image = if let Some(old) = base {
            PublishedReplica {
                root,
                admission: None,
                ..old.clone()
            }
        } else {
            let mut image = PublishedReplica {
                accounts: root.accounts.clone(),
                publications: astral_authorization_root::memory_v1_digest::DigestIndex::new(),
                root,
                verification_floor: 0,
                admission: None,
                cards: Default::default(),
                sets: Default::default(),
                source_hashes: Default::default(),
                tenant_paths: Default::default(),
                versions: Default::default(),
                details: Default::default(),
            };
            for &(kind, raw) in image.root.lifecycle.keys() {
                if kind == 3 {
                    let tenant = Id::from_bytes(raw);
                    if let Ok(path) = image.root.tenant_path_hash(tenant) {
                        image.tenant_paths.insert(tenant, path);
                    }
                }
            }
            image
        };
        let mut tx = self.pool().begin().await.map_err(|_| Incomplete)?;
        self.check(&mut tx, image.root.head()).await?;
        let now = database
            .verified_time(&mut tx)
            .await
            .map_err(|_| Incomplete)?;
        image.verification_floor = image.verification_floor.max(now);
        for batch in anchors.chunks(32) {
            let heads = current_heads(&mut tx, batch, Some(now))
                .await
                .map_err(|_| Incomplete)?;
            if heads.len() != batch.len() {
                return Err(Incomplete);
            }
            for (anchor, (head, time)) in batch.iter().zip(heads) {
                if anchor.created_at() > now {
                    return Err(Incomplete);
                }
                let budget =
                    PublicationReadBudget::new(64, 64, 64, 64, timeout).map_err(|_| Incomplete)?;
                let proof = verify_current_scope(&mut tx, anchor, budget, head, time)
                    .await
                    .map_err(|_| Incomplete)?;
                proof
                    .verify_governance_admissions(verifier)
                    .map_err(|_| Incomplete)?;
                if let Some(header) = proof
                    .ledger_header()
                    .filter(|h| Some(h.batch_id) == image.root.head().operation_id)
                {
                    if proof.batch_id() != Some(header.batch_id)
                        || image.admission.as_ref().is_some_and(|v| v != header)
                    {
                        return Err(Incomplete);
                    }
                    image.admission = Some(header.clone());
                }
                let s = anchor.scope();
                image.install_boundary(s, proof.head(), now)?;
            }
        }
        tx.rollback().await.map_err(|_| Incomplete)?;
        if self.head().await? != image.root.head() {
            return Err(ReplicaError::Moved);
        }
        Ok(image)
    }
}

impl PublishedReplica {
    fn install_boundary(
        &mut self,
        s: PublicationScope,
        head: &PublicationBoundary,
        now: i64,
    ) -> Result<(), ReplicaError> {
        let index = match s.kind {
            Kind::CardBindings => &mut self.cards,
            Kind::SharedRuleSet => &mut self.sets,
        };
        let key = (s.tenant_id, s.aggregate_id);
        if head.scope != s {
            return Err(Incomplete);
        }
        use astral_authorization_root::memory_v1_digest::{Change, Key, Table};
        let table = match s.kind {
            Kind::CardBindings => Table::UserCard,
            Kind::SharedRuleSet => Table::RuleSet,
        };
        self.publications = self
            .publications
            .prepare([Change::Put {
                key: Key::row(table, *s.aggregate_id.as_bytes()),
                fields: vec![Some(serde_json::to_vec(head).map_err(|_| Incomplete)?)],
            }])
            .map_err(|_| Incomplete)?;
        index.insert(key, head.clone());
        match s.kind {
            Kind::SharedRuleSet => {
                let source = self.root.rule_set(s.tenant_id, s.aggregate_id)?;
                let v = source.current_version.as_ref().ok_or(Incomplete)?;
                let checked =
                    astral_types::unified_authorization::IntegrityCheckedRuleSetVersion::verify(
                        &v.version,
                        &v.content,
                        &v.timestamp,
                        &v.hash_input,
                        &v.hash,
                    )
                    .map_err(|_| Incomplete)?;
                let detail =
                    PublishedRuleSetDetail::from_verified_source(head.clone(), source, now)
                        .map_err(|_| Incomplete)?;
                self.versions.insert(s.aggregate_id, checked);
                self.details.insert(key, std::sync::Arc::new(detail));
            }
            Kind::CardBindings => {
                let g = self.root.relations.objects();
                let card = g.user_card(*s.aggregate_id.as_bytes()).ok_or(Incomplete)?;
                let identity = g.identity_for_user(card.user_id).ok_or(Incomplete)?;
                let source = self.root.card_records(
                    CandidateIdentity {
                        user_id: Id::from_bytes(card.user_id),
                        identity_card_id: Id::from_bytes(identity.identity_card_id),
                        user_card_id: s.aggregate_id,
                        tenant_id: s.tenant_id,
                    },
                    now,
                )?;
                let hash = crate::unified_candidate::card_relation_hash(
                    &source,
                    source.user_card.as_ref().ok_or(Incomplete)?,
                );
                if source.generations.binding_set != Some(head.source_generation)
                    || hash != head.artifact_hash
                {
                    return Err(Incomplete);
                }
                let source_hash = source.source_facts_hash().map_err(|_| Incomplete)?;
                self.source_hashes.insert(key, source_hash);
            }
        }
        Ok(())
    }
}
