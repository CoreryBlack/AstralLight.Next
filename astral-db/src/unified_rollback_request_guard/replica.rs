//! Full snapshot for a composite node. Membership, in-flight fences and
//! application of the next committed delta are separate admission checks.
#[cfg(test)]
mod compare;
type LifecycleKeys = std::collections::BTreeMap<(u8, BinaryId), u64>;
type Affected = std::collections::BTreeSet<(u8, BinaryId)>;
use astral_authorization_root::memory_v1_digest::{Change, DigestIndex, Key, Table};
mod access;
pub mod inventory;
mod policy;
use super::UnifiedRollbackRequestGuard;
use crate::{
    memory_v1_candidate_loader::{distributed::capture_relations, CaptureBudget},
    unified_rollback_source::SourceRollbackObservation,
};
pub use access::{in_authority, online, AuthorityAccess, Creation, CreationError};
use astral_authorization_root::{
    memory_v1_db_rows::BinaryId, memory_v1_hamt::CandidateBudget, memory_v1_root::ReplicaCandidate,
};
use astral_types::unified_authorization::RegistrySnapshot;
use futures_util::TryStreamExt;
pub use policy::transition::{Account, CredentialDirectory, RelationChange, RelationDelta};
pub use policy::PublishedReplica;
use sha2::{Digest, Sha256};
use sqlx::{MySql, Row, Transaction};
use std::num::NonZeroU64;
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ReplicaError {
    #[error("unconfirmed authorization checkpoint")]
    Unconfirmed,
    #[error("incomplete authorization snapshot")]
    Incomplete,
    #[error("authorization snapshot moved during construction")]
    Moved,
    #[error("authorization snapshot deadline elapsed")]
    Timeout,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Copy, Debug, Eq, PartialEq)]
struct State {
    active: bool,
    revoked: bool,
    generation: u64,
    start: Option<i64>,
    end: Option<i64>,
}

impl State {
    fn valid(self, now: i64) -> bool {
        self.active && self.start.is_none_or(|t| now >= t) && self.end.is_none_or(|t| now < t)
    }
}

type Lifecycles = im::OrdMap<(u8, BinaryId), State>;

/// One root and its distributed lifecycle facts from the same read view.
/// Process-local session records are deliberately absent.
pub struct CapturedReplica {
    // Opaque identities bind index sharing to the exact validated predecessor.
    // They hold no relation rows, version bodies or reference to an older graph.
    identity: std::sync::Arc<()>,
    append_origin: std::sync::Arc<()>,
    parent: Option<std::sync::Arc<()>>,
    registry: RegistrySnapshot,
    tree: NonZeroU64,
    relations: ReplicaCandidate,
    lifecycle: Lifecycles,
    accounts: CredentialDirectory,
    life_index: DigestIndex,
    affected: Option<Affected>,
    inventory: u64,
    head: SourceRollbackObservation,
    digest: [u8; 32],
}

fn checkpoint_digest(
    relations: &ReplicaCandidate,
    life_index: &DigestIndex,
    registry: &RegistrySnapshot,
    inventory: u64,
    tree: NonZeroU64,
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(digest(relations.digest(), life_index));
    hash.update(registry.generation().get().to_be_bytes());
    hash.update(registry.content_hash());
    hash.update(inventory.to_be_bytes());
    hash.update(tree.get().to_be_bytes());

    hash.finalize().into()
}

impl CapturedReplica {
    fn rebuild(&self, probe: fn() -> Option<usize>) -> Result<Self, ReplicaError> {
        let relations = self
            .relations
            .rebuild_checkpoint(probe)
            .map_err(|_| ReplicaError::Incomplete)?;
        let life_index = index_states(None, &self.lifecycle, None)?;
        let digest = checkpoint_digest(
            &relations,
            &life_index,
            &self.registry,
            self.inventory,
            self.tree,
        );
        if digest != self.digest {
            return Err(ReplicaError::Unconfirmed);
        }
        Ok(Self {
            identity: std::sync::Arc::new(()),
            append_origin: std::sync::Arc::new(()),
            parent: None,
            relations,
            lifecycle: self.lifecycle.clone(),
            accounts: self.accounts.clone(),
            life_index,
            registry: self.registry.clone(),
            inventory: self.inventory,
            tree: self.tree,
            head: self.head,
            digest,
            affected: None,
        })
    }
    // Never retain a predecessor. Only verified, disjoint creations may
    // share this identity. A rebuild or governance operation starts a new one.
    pub fn extends_by_creation(&self, predecessor: &Self) -> bool {
        self.inventory > predecessor.inventory
            && self.head == predecessor.head
            && std::sync::Arc::ptr_eq(&self.append_origin, &predecessor.append_origin)
    }
    pub fn inventory_revision(&self) -> u64 {
        self.inventory
    }
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }
    pub fn head(&self) -> SourceRollbackObservation {
        self.head
    }
    pub fn relations(&self) -> &ReplicaCandidate {
        &self.relations
    }

    /// Negative eligibility guard only. Does not substitute for session
    /// verification, registry checks or PolicyEngine evaluation.
    pub fn active_subject(
        &self,
        user: BinaryId,
        identity: BinaryId,
        tenant: BinaryId,
        card: BinaryId,
        now: i64,
    ) -> bool {
        let graph = self.relations.objects();
        graph
            .identity_card(identity)
            .is_some_and(|r| r.user_id == user)
            && graph
                .user_card(card)
                .is_some_and(|r| r.user_id == user && r.tenant_id == tenant)
            && graph.is_user_card_active(card)
            && [(1, user), (2, identity), (3, tenant), (4, card)]
                .iter()
                .all(|key| self.lifecycle.get(key).is_some_and(|s| s.valid(now)))
    }
}

async fn read_lifecycle(
    tx: &mut Transaction<'_, MySql>,
    expected: usize,
) -> Result<Lifecycles, ReplicaError> {
    let mut states = Lifecycles::new();
    let mut last = None;
    let mut count = 0;
    // SQL aliases are identical across branches. Keep disabled and revoked
    // rows in the digest even though neither may serve requests.
    let mut rows = sqlx::query(
        "SELECT CAST(kind AS SIGNED) AS kind,id,CAST(state AS BINARY) AS state,CAST(generation AS UNSIGNED) AS generation,CAST(starts AS SIGNED) AS starts,CAST(ends AS SIGNED) AS ends FROM (
        SELECT 1 AS kind,user_id AS id,user_state AS state,CAST(1 AS UNSIGNED) AS generation,NULL AS starts,NULL AS ends FROM memory_user
        UNION ALL SELECT 2 AS kind,identity_card_id AS id,identity_state AS state,generation,valid_from AS starts,valid_until AS ends FROM memory_identity_card
        UNION ALL SELECT 3 AS kind,tenant_id AS id,tenant_state AS state,CAST(1 AS UNSIGNED) AS generation,NULL AS starts,NULL AS ends FROM memory_tenant
        UNION ALL SELECT 4 AS kind,user_card_id AS id,status AS state,binding_set_generation AS generation,valid_from AS starts,valid_until AS ends FROM memory_user_card
        UNION ALL SELECT 5 AS kind,rule_set_id AS id,status AS state,generation,NULL AS starts,NULL AS ends FROM memory_rule_set
        ) AS facts ORDER BY kind,id"
    ).fetch(&mut **tx);
    while let Some(row) = rows
        .try_next()
        .await
        .map_err(|_| ReplicaError::Incomplete)?
    {
        let kind = u8::try_from(
            row.try_get::<i64, _>("kind")
                .map_err(|_| ReplicaError::Incomplete)?,
        )
        .map_err(|_| ReplicaError::Incomplete)?;
        let id: BinaryId = row
            .try_get::<Vec<u8>, _>("id")
            .map_err(|_| ReplicaError::Incomplete)?
            .try_into()
            .map_err(|_| ReplicaError::Incomplete)?;
        let state = row
            .try_get::<Vec<u8>, _>("state")
            .map_err(|_| ReplicaError::Incomplete)?;
        let active = match (kind, state.as_slice()) {
            (1..=5, b"ACTIVE") => true,
            (1..=4, b"DISABLED") | (2 | 4, b"REVOKED") | (5, b"RETIRED") => false,
            _ => return Err(ReplicaError::Incomplete),
        };
        let value = State {
            active,
            revoked: state == b"REVOKED",
            generation: row
                .try_get("generation")
                .map_err(|_| ReplicaError::Incomplete)?,
            start: row
                .try_get("starts")
                .map_err(|_| ReplicaError::Incomplete)?,
            end: row.try_get("ends").map_err(|_| ReplicaError::Incomplete)?,
        };
        if value.generation == 0
            || value.generation == u64::MAX
            || value.start.zip(value.end).is_some_and(|(lo, hi)| lo >= hi)
            || count >= expected
            || last.is_some_and(|key| key >= (kind, id))
        {
            return Err(ReplicaError::Incomplete);
        }
        count += 1;
        let key = (kind, id);
        last = Some(key);
        states.insert(key, value);
    }
    Ok(states)
}

fn index_states(
    previous: Option<&DigestIndex>,
    states: &Lifecycles,
    keys: Option<&LifecycleKeys>,
) -> Result<DigestIndex, ReplicaError> {
    let mut index = previous.cloned().unwrap_or_else(DigestIndex::new);
    let mut batch = Vec::with_capacity(128);
    let mut push = |&(kind, id): &(u8, BinaryId), s: &State| -> Result<(), ReplicaError> {
        let table = match kind {
            1 => Table::User,
            2 => Table::IdentityCard,
            3 => Table::Tenant,
            4 => Table::UserCard,
            5 => Table::RuleSet,
            _ => return Err(ReplicaError::Incomplete),
        };
        batch.push(Change::Put {
            key: Key::row(table, id),
            fields: vec![
                Some(vec![s.active as u8, s.revoked as u8]),
                Some(s.generation.to_be_bytes().to_vec()),
                s.start.map(|v| v.to_be_bytes().to_vec()),
                s.end.map(|v| v.to_be_bytes().to_vec()),
            ],
        });
        if batch.len() == 128 {
            index = index
                .prepare(batch.drain(..))
                .map_err(|_| ReplicaError::Incomplete)?;
        }
        Ok(())
    };
    if let Some(keys) = keys {
        for key in keys.keys() {
            push(key, states.get(key).ok_or(ReplicaError::Incomplete)?)?;
        }
    } else {
        for (key, value) in states {
            push(key, value)?;
        }
    }
    index.prepare(batch).map_err(|_| ReplicaError::Incomplete)
}

fn digest(relations: [u8; 32], index: &DigestIndex) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"astrallight/replica/2\0");
    hash.update(relations);
    hash.update(index.digest());
    hash.finalize().into()
}

impl UnifiedRollbackRequestGuard {
    /// No SQL connection escapes this bounded bootstrap operation.
    pub async fn capture_replica(
        &self,
        budget: CaptureBudget,
        probe: fn() -> Option<usize>,
        deadline: Duration,
    ) -> Result<CapturedReplica, ReplicaError> {
        ReplicaSource::Witnessed(self)
            .capture(budget, probe, deadline)
            .await
    }
}
enum ReplicaSource<'a> {
    Witnessed(&'a UnifiedRollbackRequestGuard),
    #[cfg(feature = "test-support")]
    Fixture(&'a sqlx::MySqlPool),
}
impl ReplicaSource<'_> {
    fn pool(&self) -> &sqlx::MySqlPool {
        match self {
            Self::Witnessed(guard) => &guard.source_pool,
            #[cfg(feature = "test-support")]
            Self::Fixture(pool) => pool,
        }
    }
    async fn head(&self) -> Result<SourceRollbackObservation, ReplicaError> {
        match self {
            Self::Witnessed(guard) => guard
                .verified_head()
                .await
                .map_err(|_| ReplicaError::Unconfirmed),
            #[cfg(feature = "test-support")]
            Self::Fixture(_) => Ok(SourceRollbackObservation {
                checkpoint: astral_types::unified_authorization::RollbackCheckpoint {
                    generation: NonZeroU64::MIN,
                    source_commitment: [0; 32],
                    keyset_commitment: [0; 32],
                },
                root_schedule_commitment: [0; 32],
                operation_id: None,
            }),
        }
    }
    async fn check(
        &self,
        tx: &mut Transaction<'_, MySql>,
        head: SourceRollbackObservation,
    ) -> Result<(), ReplicaError> {
        match self {
            Self::Witnessed(guard) => {
                if guard
                    .source
                    .observe_in_transaction(tx)
                    .await
                    .map_err(|_| ReplicaError::Unconfirmed)?
                    != head
                {
                    Err(ReplicaError::Moved)
                } else {
                    Ok(())
                }
            }
            #[cfg(feature = "test-support")]
            Self::Fixture(_) => Ok(()),
        }
    }
    async fn capture(
        &self,
        budget: CaptureBudget,
        probe: fn() -> Option<usize>,
        deadline: Duration,
    ) -> Result<CapturedReplica, ReplicaError> {
        use ReplicaError::*;
        tokio::time::timeout(deadline, async {
            let head = self.head().await?;
            let (rows, lifecycle, registry, tree, inventory, accounts) = {
                let mut connection = crate::UnifiedConnection::acquire(self.pool())
                    .await
                    .map_err(|_| Incomplete)?;
                let mut tx = connection.snapshot().await.map_err(|_| Incomplete)?;
                self.check(&mut tx, head).await?;
                let inventory = inventory::revision(&mut tx).await?;
                let lifecycle = read_lifecycle(&mut tx, budget.max_rows).await?;
                let rows = capture_relations(&mut tx, budget)
                    .await
                    .map_err(|_| Incomplete)?;
                if lifecycle.len()
                    != rows.users.len()
                        + rows.identity_cards.len()
                        + rows.tenants.len()
                        + rows.user_cards.len()
                        + rows.rule_sets.len()
                {
                    return Err(Incomplete);
                }
                inventory::verify_seed(&mut tx, inventory, &lifecycle).await?;
                let registry = crate::unified_candidate::capture_registry_candidate_in_tx(&mut tx)
                    .await
                    .map_err(|_| Incomplete)?;
                let tree = sqlx::query_scalar::<_, u64>(
                    "SELECT generation FROM unified_auth_tenant_tree_head WHERE singleton_id=1",
                )
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| Incomplete)?;
                let tree = NonZeroU64::new(tree)
                    .filter(|v| v.get() != u64::MAX)
                    .ok_or(Incomplete)?;
                let accounts = CredentialDirectory::capture(&mut tx).await?;
                tx.rollback().await.map_err(|_| Incomplete)?;
                connection.release();
                (rows, lifecycle, registry, tree, inventory, accounts)
            };
            let built = tokio::task::spawn_blocking(move || {
                let life_index = index_states(None, &lifecycle, None)?;
                let relations = ReplicaCandidate::from_snapshot(
                    rows,
                    CandidateBudget {
                        max_table_rows: budget.max_rows,
                        max_bindings_per_read: budget.max_rows,
                    },
                    probe,
                )
                .map_err(|_| Incomplete)?;
                let digest = checkpoint_digest(&relations, &life_index, &registry, inventory, tree);
                Ok(CapturedReplica {
                    identity: std::sync::Arc::new(()),
                    append_origin: Default::default(),
                    parent: None,
                    relations,
                    registry,
                    tree,
                    lifecycle,
                    accounts,
                    life_index,
                    affected: None,
                    inventory,
                    head,
                    digest,
                })
            })
            .await
            .map_err(|_| Incomplete)??;
            if self.head().await? != head {
                return Err(Moved);
            }
            Ok(built)
        })
        .await
        .map_err(|_| Timeout)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn incremental_lifecycle_index_matches_cold_build_across_batches() {
        let mut rows = Lifecycles::new();
        for id in 1u128..=300 {
            rows.insert(
                (4, id.to_be_bytes()),
                State {
                    active: true,
                    revoked: false,
                    generation: 1,
                    start: None,
                    end: None,
                },
            );
        }
        let previous = index_states(None, &rows, None).unwrap();
        let mut changes = LifecycleKeys::new();
        for id in (1u128..=301).step_by(2) {
            let key = (4, id.to_be_bytes());
            changes.insert(key, u64::from(id <= 300));
            rows.insert(
                key,
                State {
                    active: false,
                    revoked: true,
                    generation: 2,
                    start: None,
                    end: Some(10),
                },
            );
        }
        let updated = index_states(Some(&previous), &rows, Some(&changes)).unwrap();
        assert_ne!(digest([1; 32], &previous), digest([1; 32], &updated));
        assert_eq!(
            digest([1; 32], &updated),
            digest([1; 32], &index_states(None, &rows, None).unwrap())
        );
    }

    #[test]
    fn expiry_and_revocation_are_bound_to_the_replica() {
        let state = State {
            active: true,
            revoked: false,
            generation: 1,
            start: Some(10),
            end: Some(15),
        };
        assert!(!state.valid(9));
        assert!(state.valid(10));
        assert!(!state.valid(15));
        let key = (4, [3; 16]);
        let before = digest(
            [1; 32],
            &index_states(None, &im::ordmap! {key => state}, None).unwrap(),
        );
        for changed in [
            State {
                active: false,
                ..state
            },
            State {
                generation: 2,
                ..state
            },
            State { end: None, ..state },
            State {
                active: false,
                revoked: true,
                ..state
            },
        ] {
            assert_ne!(
                before,
                digest(
                    [1; 32],
                    &index_states(None, &im::ordmap! {key => changed}, None).unwrap()
                )
            );
        }
    }
}
