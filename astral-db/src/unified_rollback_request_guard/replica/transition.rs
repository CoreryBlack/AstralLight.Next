//! Materialization of one ordered, authenticated delta. No SQL transaction,
//! policy evaluation or network call can occur while deriving this successor.
use super::super::{checkpoint_digest, index_states, LifecycleKeys};
use super::{
    CandidateIdentity, CapturedReplica, Id, Incomplete, Kind, NonZeroU64, PublicationBoundary,
    PublishedReplica, ReplicaError, State,
};
use astral_authorization_root::{
    memory_v1_db_rows::{BinaryId, IdentityCardRow, RuleSetStatus, UserCardStatus, UserRow},
    memory_v1_root::ManagementMutationV2 as Mutation,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, sync::Arc};
type Result<T> = std::result::Result<T, ReplicaError>;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Account {
    pub id: Id,
    pub user: Id,
    pub generation: NonZeroU64,
    pub login: Vec<u8>,
    pub verifier: String,
    pub active: bool,
    pub mfa: bool,
}
#[derive(Clone, Default)]
pub struct CredentialDirectory {
    ordered: im::Vector<Id>,
    by_login: im::OrdMap<Vec<u8>, Arc<Account>>,
    by_id: im::OrdMap<Id, Arc<Account>>,
    digest: [u8; 32],
}
impl CredentialDirectory {
    pub(in super::super) async fn capture(
        tx: &mut sqlx::Transaction<'_, sqlx::MySql>,
    ) -> Result<Self> {
        use futures_util::TryStreamExt;
        use sqlx::Row;
        let mut rows=sqlx::query("SELECT credential_id,user_id,login_name,password_hash,credential_state,generation,IF(mfa_required=1 OR EXISTS(SELECT 1 FROM unified_auth_user_mfa m WHERE m.user_id=k.user_id),1,0) AS required FROM unified_auth_credential k ORDER BY credential_id").fetch(&mut **tx);
        let mut accounts = Self::default();
        while let Some(row) = rows.try_next().await.map_err(|_| Incomplete)? {
            let bytes = |key: &str| row.try_get::<Vec<u8>, _>(key).map_err(|_| Incomplete);
            let id = |key: &str| -> Result<Id> {
                Ok(Id::from_bytes(
                    bytes(key)?.try_into().map_err(|_| Incomplete)?,
                ))
            };
            let active = match bytes("credential_state")?.as_slice() {
                b"ACTIVE" => true,
                b"DISABLED" | b"REVOKED" => false,
                _ => return Err(Incomplete),
            };
            accounts.append(Account {
                id: id("credential_id")?,
                user: id("user_id")?,
                login: bytes("login_name")?,
                verifier: String::from_utf8(bytes("password_hash")?).map_err(|_| Incomplete)?,
                generation: NonZeroU64::new(row.try_get("generation").map_err(|_| Incomplete)?)
                    .ok_or(Incomplete)?,
                active,
                mfa: row.try_get::<i64, _>("required").map_err(|_| Incomplete)? != 0,
            })?;
        }
        Ok(accounts)
    }
    pub fn lookup(&self, login: &[u8]) -> Option<Arc<Account>> {
        self.by_login.get(login).cloned()
    }
    pub fn account(&self, id: Id) -> Option<Arc<Account>> {
        self.by_id.get(&id).cloned()
    }
    pub fn commitment(&self) -> [u8; 32] {
        self.digest
    }
    pub(super) fn rows(&self) -> Vec<Account> {
        self.ordered
            .iter()
            .map(|id| (*self.by_id[id]).clone())
            .collect()
    }
    pub(super) fn append(&mut self, a: Account) -> Result<()> {
        if a.login.is_empty()
            || a.login.len() > 255
            || a.verifier.is_empty()
            || a.verifier.len() > 1024
            || a.id.as_bytes() == &[0; 16]
            || self.by_login.contains_key(&a.login)
            || self.by_id.contains_key(&a.id)
        {
            return Err(Incomplete);
        }
        self.digest = Sha256::new()
            .chain_update(b"astral/credential-set/v3\0")
            .chain_update(self.digest)
            .chain_update(serde_json::to_vec(&a).map_err(|_| Incomplete)?)
            .finalize()
            .into();
        let a = Arc::new(a);
        self.by_login.insert(a.login.clone(), a.clone());
        self.ordered.push_back(a.id);
        self.by_id.insert(a.id, a);
        Ok(())
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelationDelta {
    pub operation: Id,
    pub actor: CandidateIdentity,
    pub tenant: Id,
    pub request: [u8; 32],
    pub observed: i64,
    pub decisions: [u8; 32],
    pub scopes: [u8; 32],
    pub changes: Vec<RelationChange>,
    // Retain exact original bytes for conflict review, never a parsed
    // substitute. Creation and credential secrets do not belong here.
    pub review: Option<String>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum RelationChange {
    Principal {
        identity: Id,
        account: Account,
    },
    Object {
        aggregate: Id,
        before: u64,
        mutation: Box<Mutation>,
    },
}
impl PublishedReplica {
    pub fn credentials(&self) -> &CredentialDirectory {
        &self.accounts
    }
    pub fn with_credentials(mut self, accounts: Vec<Account>) -> Result<Self> {
        for a in accounts {
            if self
                .root
                .relations
                .objects()
                .identity_for_user(*a.user.as_bytes())
                .is_none()
            {
                return Err(Incomplete);
            }
            self.accounts.append(a)?;
        }
        Ok(self)
    }
    pub fn identity_generation(&self, user: Id, now: i64) -> Option<(NonZeroU64, Option<i64>)> {
        let row = self
            .root
            .relations
            .objects()
            .identity_for_user(*user.as_bytes())?;
        let state = self
            .root
            .lifecycle_at(2, Id::from_bytes(row.identity_card_id))
            .ok()?;
        let person = self.root.lifecycle_at(1, user).ok()?;
        (state.valid(now) && person.valid(now))
            .then_some((NonZeroU64::new(state.generation)?, state.end))
    }
    pub fn subject_expiry(&self, id: CandidateIdentity, now: i64) -> Option<i64> {
        if self.identify(id.user_id, id.user_card_id, now) != Some(id) {
            return None;
        }
        let mut expiry = i64::MAX;
        for (kind, key) in [
            (1, id.user_id),
            (2, id.identity_card_id),
            (3, id.tenant_id),
            (4, id.user_card_id),
        ] {
            if let Some(end) = self.root.lifecycle_at(kind, key).ok()?.end {
                expiry = expiry.min(end)
            }
        }
        Some(expiry)
    }
    pub fn identify(&self, user: Id, card: Id, now: i64) -> Option<CandidateIdentity> {
        let graph = self.root.relations.objects();
        let identity_card_id =
            Id::from_bytes(graph.identity_for_user(*user.as_bytes())?.identity_card_id);
        let tenant_id = Id::from_bytes(graph.user_card(*card.as_bytes())?.tenant_id);
        self.root
            .active_subject(
                *user.as_bytes(),
                *identity_card_id.as_bytes(),
                *tenant_id.as_bytes(),
                *card.as_bytes(),
                now,
            )
            .then_some(CandidateIdentity {
                user_id: user,
                user_card_id: card,
                identity_card_id,
                tenant_id,
            })
    }

    pub fn derive(&self, delta: &RelationDelta, proof: [u8; 32], governance: bool) -> Result<Self> {
        let old = &self.root;
        let tenant = delta.tenant;
        let actor = delta.actor;
        if delta.observed <= 0
            || delta.changes.is_empty()
            || delta.changes.len() > 4096
            || (!governance && delta.changes.len() != 1)
            || self.identify(actor.user_id, actor.user_card_id, delta.observed) != Some(actor)
            || delta.decisions == [0; 32]
            || delta.scopes == [0; 32]
            || proof == [0; 32]
        {
            return Err(Incomplete);
        }
        let mut lifecycle = old.lifecycle.clone();
        let mut keys = LifecycleKeys::new();
        let mut next = None;
        let mut accounts = self.accounts.clone();
        let mut sets = BTreeSet::new();
        let mut cards = BTreeSet::new();
        for change in &delta.changes {
            let base = next.as_ref().unwrap_or(&old.relations);
            let graph = base.objects();
            let fresh = State {
                active: true,
                revoked: false,
                generation: 1,
                start: None,
                end: None,
            };
            let successor = match change {
                RelationChange::Principal { identity, account } => {
                    if governance || !account.active || account.generation.get() != 1 || account.mfa
                    {
                        return Err(Incomplete);
                    }
                    let user_id = *account.user.as_bytes();
                    let identity_card_id = *identity.as_bytes();
                    accounts.append(account.clone())?;
                    for key in [(1, user_id), (2, identity_card_id)] {
                        if lifecycle.insert(key, fresh).is_some() {
                            return Err(Incomplete);
                        }
                        keys.insert(key, 1);
                    }
                    base.append_principals(
                        vec![UserRow { user_id }],
                        vec![IdentityCardRow {
                            identity_card_id,
                            user_id,
                        }],
                    )
                }
                RelationChange::Object {
                    aggregate,
                    before,
                    mutation,
                } => {
                    let id = *aggregate.as_bytes();
                    let (kind, active) = match mutation.as_ref() {
                        Mutation::RuleSetCreate { rule_set, .. }
                            if !governance
                                && rule_set.rule_set_id == id
                                && rule_set.owner_tenant_id == *tenant.as_bytes()
                                && rule_set.status == RuleSetStatus::Active =>
                        {
                            (5, Some(true))
                        }
                        Mutation::UserCardCreate { row }
                            if !governance
                                && row.user_card_id == id
                                && row.tenant_id == *tenant.as_bytes()
                                && row.status == UserCardStatus::Active =>
                        {
                            (4, Some(true))
                        }
                        Mutation::RuleSetRetire { rule_set_id }
                            if governance && *rule_set_id == id =>
                        {
                            (5, Some(false))
                        }
                        Mutation::VersionPublish { rule_set_id, .. }
                            if governance && *rule_set_id == id =>
                        {
                            (5, None)
                        }
                        Mutation::UserCardStatus {
                            user_card_id,
                            status,
                        } if governance && *user_card_id == id => {
                            (4, Some(*status == UserCardStatus::Active))
                        }
                        Mutation::BindingCreate { row, .. }
                            if governance && row.user_card_id == id =>
                        {
                            (4, None)
                        }
                        Mutation::BindingRemove { binding_id, .. }
                            if governance && binding_card(graph, *binding_id)? == id =>
                        {
                            (4, None)
                        }
                        Mutation::ConfirmationCreate { row }
                            if governance && binding_card(graph, row.binding_id)? == id =>
                        {
                            (4, None)
                        }
                        Mutation::ConfirmationRevoke {
                            confirmation_id, ..
                        } if governance
                            && graph
                                .card_candidate(id)
                                .map_err(|_| Incomplete)?
                                .bindings
                                .iter()
                                .any(|b| {
                                    graph.binding_confirmations(b.binding_id).is_ok_and(|cs| {
                                        cs.iter().any(|c| c.confirmation_id == *confirmation_id)
                                    })
                                }) =>
                        {
                            (4, None)
                        }
                        _ => return Err(Incomplete),
                    };
                    let key = (kind, id);
                    let mut state = if governance {
                        let state = *lifecycle.get(&key).ok_or(Incomplete)?;
                        let owner = if kind == 4 {
                            graph.user_card(id).ok_or(Incomplete)?.tenant_id
                        } else {
                            graph.rule_set(id).ok_or(Incomplete)?.owner_tenant_id
                        };
                        if state.generation != *before
                            || owner != *tenant.as_bytes()
                            || state.revoked
                        {
                            return Err(Incomplete);
                        }
                        State {
                            generation: before.checked_add(1).ok_or(Incomplete)?,
                            ..state
                        }
                    } else {
                        if *before != 0 || lifecycle.contains_key(&key) {
                            return Err(Incomplete);
                        }
                        fresh
                    };
                    if let Some(value) = active {
                        state.active = value;
                        state.revoked = kind == 5 && !value
                    }
                    if kind == 5 {
                        sets.insert(id);
                    } else {
                        cards.insert(id);
                    }
                    lifecycle.insert(key, state);
                    keys.insert(key, state.generation);
                    match mutation.as_ref() {
                        Mutation::UserCardCreate { row } => base.append_unbound_card(row.clone()),
                        other => base.apply(other),
                    }
                }
            }
            .map_err(|_| Incomplete)?;
            next = Some(successor);
        }
        let relations = next.ok_or(Incomplete)?;
        let affected = relations
            .objects()
            .validate_serving_delta(sets.iter().copied(), cards.iter().copied())
            .map_err(|_| Incomplete)?
            .into_iter()
            .map(|id| (4, id))
            .chain(sets.into_iter().map(|id| (5, id)))
            .collect();
        let life_index = index_states(Some(&old.life_index), &lifecycle, Some(&keys))?;
        let inventory = old
            .inventory
            .checked_add(u64::from(!governance))
            .ok_or(Incomplete)?;
        let digest = checkpoint_digest(&relations, &life_index, &old.registry, inventory, old.tree);
        let mut head = old.head;
        if governance {
            head.operation_id = Some(delta.operation);
            head.checkpoint.generation = head
                .checkpoint
                .generation
                .checked_add(1)
                .ok_or(Incomplete)?;
            head.checkpoint.source_commitment = Sha256::new()
                .chain_update(b"astral/authority-transition/v3\0")
                .chain_update(head.checkpoint.source_commitment)
                .chain_update(proof)
                .chain_update(digest)
                .finalize()
                .into();
        }
        let root = Arc::new(CapturedReplica {
            identity: Arc::new(()),
            append_origin: if governance {
                Arc::new(())
            } else {
                old.append_origin.clone()
            },
            parent: Some(old.identity.clone()),
            registry: old.registry.clone(),
            tree: old.tree,
            relations,
            accounts: accounts.clone(),
            lifecycle,
            life_index,
            affected: Some(affected),
            inventory,
            head,
            digest,
        });
        let mut image = Self {
            root,
            accounts,
            verification_floor: self.verification_floor.max(delta.observed),
            admission: None,
            ..self.clone()
        };
        for scope in image.root.publication_changes()? {
            let id = scope.aggregate_id;
            let key = (scope.tenant_id, id);
            let (generation, artifact_hash, prior) = match scope.kind {
                Kind::SharedRuleSet => {
                    let source = image.root.rule_set(scope.tenant_id, id)?;
                    (
                        source.generation.ok_or(Incomplete)?,
                        crate::unified_candidate::shared_rule_set_hash(id, &source),
                        image.sets.get(&key),
                    )
                }
                Kind::CardBindings => {
                    let graph = image.root.relations.objects();
                    let user = graph.user_card(*id.as_bytes()).ok_or(Incomplete)?.user_id;
                    let identity = graph.identity_for_user(user).ok_or(Incomplete)?;
                    let card = image.root.card_records(
                        CandidateIdentity {
                            user_id: Id::from_bytes(user),
                            identity_card_id: Id::from_bytes(identity.identity_card_id),
                            tenant_id: scope.tenant_id,
                            user_card_id: id,
                        },
                        delta.observed,
                    )?;
                    (
                        card.generations.binding_set.ok_or(Incomplete)?,
                        crate::unified_candidate::card_relation_hash(
                            &card,
                            card.user_card.as_ref().ok_or(Incomplete)?,
                        ),
                        image.cards.get(&key),
                    )
                }
            };
            let revision = match prior {
                Some(p) => p.publication_revision.checked_add(1).ok_or(Incomplete)?,
                None => NonZeroU64::MIN,
            };
            let commitment_hash = Sha256::new()
                .chain_update(b"astral/scope-boundary/v3\0")
                .chain_update(prior.map_or([0; 32], |p| p.commitment_hash))
                .chain_update(proof)
                .chain_update(scope.tenant_id.as_bytes())
                .chain_update(id.as_bytes())
                .chain_update(revision.get().to_be_bytes())
                .chain_update(generation.get().to_be_bytes())
                .chain_update(artifact_hash)
                .finalize()
                .into();
            image.install_boundary(
                scope,
                &PublicationBoundary {
                    scope,
                    publication_revision: revision,
                    source_generation: generation,
                    artifact_hash,
                    commitment_hash,
                },
                delta.observed,
            )?;
        }
        Ok(image)
    }
}
fn binding_card(
    g: &astral_authorization_root::memory_v1_hamt::HamtCandidate,
    id: BinaryId,
) -> Result<BinaryId> {
    Ok(g.binding(id)
        .map_err(|_| Incomplete)?
        .ok_or(Incomplete)?
        .user_card_id)
}
