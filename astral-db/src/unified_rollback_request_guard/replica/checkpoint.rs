//! Portable current authority. No sessions, grants from a previous root,
//! precompiled predicates or peer-supplied derived indexes are trusted.
use super::super::{checkpoint_digest, index_states};
use super::{
    transition::{Account, CredentialDirectory},
    CapturedReplica, Id, Incomplete, PublicationBoundary, PublishedReplica, ReplicaError, State,
};
use crate::unified_rollback_source::SourceRollbackObservation;
use astral_authorization_root::{
    memory_v1_db_rows::CandidateRows, memory_v1_root::ReplicaCandidate,
};
use std::{num::NonZeroU64, sync::Arc};
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    registry: Vec<astral_types::unified_authorization::RegistryEntry>,
    rows: CandidateRows,
    archived: Vec<([u8; 16], Vec<u8>)>,
    accounts: Vec<Account>,
    lifecycle: Vec<((u8, [u8; 16]), State)>,
    heads: Vec<PublicationBoundary>,
    inventory: u64,
    tree: NonZeroU64,
    head: SourceRollbackObservation,
    verified: i64,
}
impl PublishedReplica {
    pub fn publications_digest(&self) -> [u8; 32] {
        self.publications.digest()
    }
    pub fn transfer(&self) -> Result<Vec<u8>, ReplicaError> {
        let source = &self.root;
        let (rows, archived) = source.relations.objects().transfer_rows();
        serde_json::to_vec(&Checkpoint {
            registry: source.registry.declarations(),
            rows,
            archived,
            accounts: self.accounts.rows(),
            lifecycle: source.lifecycle.iter().map(|(k, v)| (*k, *v)).collect(),
            heads: self
                .cards
                .values()
                .chain(self.sets.values())
                .cloned()
                .collect(),
            inventory: source.inventory,
            tree: source.tree,
            head: source.head,
            verified: self.verification_floor,
        })
        .map_err(|_| Incomplete)
    }
    pub fn peer_candidate(
        &self,
        wire: &[u8],
        probe: fn() -> Option<usize>,
    ) -> Result<Self, ReplicaError> {
        let (budget, _) = self.root.relations.objects().budget_and_row_count();
        Self::restore_peer(
            wire,
            self.root.registry.generation(),
            *self.root.registry.content_hash(),
            budget,
            probe,
        )
    }
    pub fn restore_peer(
        wire: &[u8],
        generation: NonZeroU64,
        commitment: [u8; 32],
        budget: super::super::CandidateBudget,
        probe: fn() -> Option<usize>,
    ) -> Result<Self, ReplicaError> {
        let input: Checkpoint = serde_json::from_slice(wire).map_err(|_| Incomplete)?;
        let registry =
            astral_types::unified_authorization::RegistrySnapshot::new(generation, input.registry)
                .map_err(|_| Incomplete)?;
        if *registry.content_hash() != commitment {
            return Err(Incomplete);
        }

        let relations = ReplicaCandidate::from_transfer(input.rows, input.archived, budget, probe)
            .map_err(|_| Incomplete)?;
        let mut lifecycle = super::super::Lifecycles::new();
        for (key, state) in input.lifecycle {
            if lifecycle.insert(key, state).is_some() {
                return Err(Incomplete);
            }
        }
        let life_index = index_states(None, &lifecycle, None)?;

        let digest = checkpoint_digest(
            &relations,
            &life_index,
            &registry,
            input.inventory,
            input.tree,
        );
        let mut accounts = CredentialDirectory::default();
        for row in input.accounts {
            if relations
                .objects()
                .identity_for_user(*row.user.as_bytes())
                .is_none()
            {
                return Err(Incomplete);
            }
            accounts.append(row)?;
        }
        let root = Arc::new(CapturedReplica {
            identity: Arc::new(()),
            append_origin: Arc::new(()),
            parent: None,
            registry,
            tree: input.tree,
            relations,
            lifecycle,
            life_index,
            accounts: accounts.clone(),
            affected: None,
            inventory: input.inventory,
            head: input.head,
            digest,
        });
        let mut image = Self {
            root,
            accounts,
            publications: astral_authorization_root::memory_v1_digest::DigestIndex::new(),
            admission: None,
            verification_floor: input.verified,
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
        if input.verified <= 0 || input.heads.len() != image.root.scopes()?.len() {
            return Err(Incomplete);
        }
        for h in input.heads {
            image.install_boundary(h.scope, &h, input.verified)?;
        }
        Ok(image)
    }
}
