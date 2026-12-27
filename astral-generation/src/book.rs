//! The replicated state machine contains no MySQL connections, wall clock,
//! externally supplied ALLOW, process-local reader, or historical root.
use crate::{Id, Scope};
use im::OrdMap;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub type Fingerprint = [u8; 32];
pub(crate) type Node = u64;
const MAX_ACTIVE: usize = 1024;
const MAX_KEYS: usize = 1024;
mod content;
pub(crate) use content::{binary, Address, Custody, Proof, MAX_CONTENT, PART};
mod edits;
use content::{MAX_BACKLOG, RESERVED};
pub use edits::{Edit, Resolution, Review, Submission};
use std::sync::Arc;
pub(crate) const MAX_RECEIPTS: usize = 1 << 16;
// One directory entry per written or explicitly sealed object. Leave
// a complete emergency batch available after ordinary admission closes.
const MAX_OBJECTS: usize = 1 << 17;
const ZERO: Fingerprint = [0; 32];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Object(Fingerprint);
impl From<Object> for String {
    fn from(value: Object) -> String {
        hex::encode(value.0)
    }
}
impl TryFrom<String> for Object {
    type Error = hex::FromHexError;
    fn try_from(v: String) -> Result<Self, Self::Error> {
        let mut bytes = [0; 32];
        hex::decode_to_slice(v, &mut bytes)?;
        Ok(Self(bytes))
    }
}
impl Object {
    pub fn bytes(self) -> Fingerprint {
        self.0
    }
    pub fn new(domain: &[u8], value: &[u8]) -> Self {
        Self(
            Sha256::new()
                .chain_update(b"astral/object/v2\0")
                .chain_update((domain.len() as u64).to_be_bytes())
                .chain_update(domain)
                .chain_update(value)
                .finalize()
                .into(),
        )
    }
    pub fn scope(scope: Scope) -> Self {
        Self::new(
            b"scope",
            &serde_json::to_vec(&scope).expect("fixed serializable scope"),
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Instance {
    pub node: Node,
    pub boot: Id,
}
impl Instance {
    pub fn fresh(node: u64) -> Self {
        Self {
            node,
            boot: Id::from_bytes(*uuid::Uuid::new_v4().as_bytes()),
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stamp {
    pub generation: u64,
    pub digest: Fingerprint,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Writer {
    pub instance: Instance,
    pub epoch: u64,
    pub sealed: bool,
}

/// Only the latest handoff receipt per object is needed for exact readback.
/// An older request can never be inferred from a greater epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assignment {
    pub base: Stamp,
    pub previous: Writer,
    pub assigned: Writer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Change {
    Governance,
    Creation,
    Session,
    Credential,
    Rotation,
    Mapping,
}
impl Change {
    /// Only these operations append to the shared, witnessed relation
    /// tree. Other effects retain their own exact persisted commitment.
    pub fn changes_relations(self) -> bool {
        matches!(self, Self::Creation | Self::Governance)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proposal {
    pub id: Id,
    pub digest: Fingerprint,
    pub actor: Id,
    pub kind: Change,
    pub origin: Instance,
    pub scopes: Vec<Scope>,
    pub qualification: Vec<(Scope, u64)>,
    pub writes: BTreeMap<Object, (Stamp, Writer)>,
    pub reads: BTreeMap<Object, Stamp>,
    /// Only populated while submitting a proposal. A committed header has
    /// no inline bytes. Read the verified body using Book::material.
    #[serde(skip)]
    pub(crate) material: Vec<u8>,
    /// An early restriction survives cancellation, timeout and replacement.
    pub restriction: bool,
    pub edit: Option<Edit>,
    pub expires_ms: i64,
}
impl Proposal {
    fn intersects(&self, other: &Self) -> bool {
        self.writes
            .keys()
            .any(|k| other.writes.contains_key(k) || other.reads.contains_key(k))
            || self.reads.keys().any(|k| other.writes.contains_key(k))
    }
    fn same_base(&self, other: &Self) -> bool {
        self.writes
            .iter()
            .any(|(k, (base, _))| other.writes.get(k).is_some_and(|(stamp, _)| base == stamp))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntryStatus {
    Preparing,
    Drained,
    Conditional(u64),
    Decided(u64),
    Activated(u64),
    Aborted(u64),
    Satisfied(u64),
    Superseded(u64),
}
impl EntryStatus {
    pub fn terminal(self) -> bool {
        matches!(
            self,
            Self::Activated(_) | Self::Aborted(_) | Self::Satisfied(_) | Self::Superseded(_)
        )
    }
    pub fn decided(self) -> bool {
        matches!(self, Self::Decided(_) | Self::Activated(_))
    }
}

/// A non-restricting publication also drains every current holder. It
/// must never report that barrier as proof of global revocation (T2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Coverage {
    Awaiting,
    Publication(u64),
    Restriction(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditOutcome {
    pub committed_at: i64,
    pub operation_count: u16,
    pub admission_digest: Fingerprint,
    pub scope_digest: Fingerprint,
}
impl EditOutcome {
    fn valid(&self) -> bool {
        self.committed_at > 0
            && self.operation_count > 0
            && self.admission_digest != ZERO
            && self.scope_digest != ZERO
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    /// Retained after activation so reconciliation stays bound to the
    /// initiating principal and incarnation even after content reclamation.
    pub origin: Instance,
    pub actor: Id,
    pub kind: Change,
    pub drain_commitment: Option<Fingerprint>,
    pub opened: u64,
    pub submission: Option<Submission>,
    pub edit_outcome: Option<EditOutcome>,
    pub publication: Option<Id>,
    pub proposal: Fingerprint,
    pub digest: Fingerprint,
    pub status: EntryStatus,
    coverage: Coverage,
    /// A conditional position has no effect unless the unique FINALIZE
    /// exists. Even an invalidated attempt retains its original position.
    pub conditional: Option<u64>,
    pub stopped: Option<u64>,
    pub decided: Option<u64>,
    pub authorization: Option<Fingerprint>,
    pub installation: Option<Fingerprint>,
    pub result: Option<Fingerprint>,
    pub divergence: Option<(Instance, Fingerprint)>,
}

impl Receipt {
    pub fn barrier_position(&self) -> Option<u64> {
        match self.coverage {
            Coverage::Awaiting => None,
            Coverage::Publication(at) | Coverage::Restriction(at) => Some(at),
        }
    }
    pub fn blocked_position(&self) -> Option<u64> {
        match self.coverage {
            Coverage::Restriction(at) => Some(at),
            _ => None,
        }
    }

    /// Only an uncommitted reservation, or the exact open TRY of a
    /// restriction, can be closed. Expiry is never a release proof.
    pub fn awaiting_disposition(&self, p: &Proposal) -> bool {
        !self.status.decided()
            && !self.status.terminal()
            && (!p.restriction || matches!(self.status, EntryStatus::Conditional(_)))
    }

    pub fn installation_from_decision(&self) -> Result<Fingerprint, Error> {
        if self.divergence.is_some() || !self.status.decided() {
            return Err(Error::Conflict);
        }
        Ok(Sha256::new()
            .chain_update(b"astral/install/decision/v3\0")
            .chain_update(self.authorization.ok_or(Error::Pending)?)
            .chain_update(self.proposal)
            .chain_update(self.digest)
            .chain_update(self.opened.to_be_bytes())
            .chain_update(self.conditional.ok_or(Error::Pending)?.to_be_bytes())
            .chain_update(self.decided.ok_or(Error::Pending)?.to_be_bytes())
            .finalize()
            .into())
    }
    pub fn persistence_proof(&self, evidence: Fingerprint) -> Result<Fingerprint, Error> {
        if evidence == ZERO {
            return Err(Error::Invalid);
        }
        Ok(Sha256::new()
            .chain_update(b"astral/persisted/v2\0")
            .chain_update(self.proposal)
            .chain_update(self.conditional.ok_or(Error::Pending)?.to_be_bytes())
            .chain_update(self.decided.ok_or(Error::Pending)?.to_be_bytes())
            .chain_update(evidence)
            .finalize()
            .into())
    }
    pub fn verify_persistence(&self, evidence: Fingerprint) -> Result<(), Error> {
        if self.installation != Some(self.persistence_proof(evidence)?) {
            return Err(Error::Conflict);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Command {
    Reconcile(Box<crate::recovery::Observation>),
    Incident(Box<crate::accountability::Entry>),

    Recover,
    Join {
        root: Fingerprint,
        at: u64,
    },
    /// New delivery eligibility for this boot. CAS on the last admission,
    /// independent of holder membership and the fixed object writer.
    Readmit {
        previous: u64,
        through: u64,
        activation: u64,
        root: Fingerprint,
    },
    Depart,
    Open {
        header: Box<Proposal>,
        custody: Proof,
    },
    /// Each caller binds its own boot, the operation and the original proposal.
    Drained {
        effects: crate::EffectDrain,
        op: Id,
        proposal: Fingerprint,
    },
    Try {
        op: Id,
        proposal: Fingerprint,
        observation: Fingerprint,
        lower_ms: i64,
    },
    Finalize {
        op: Id,
        position: u64,
        observation: Fingerprint,
        upper_ms: i64,
    },
    Applied {
        edit_outcome: Option<EditOutcome>,
        op: Id,
        proof: Fingerprint,
        result: Fingerprint,
    },
    CloseAttempt {
        op: Id,
        proposal: Fingerprint,
        position: u64,
    },
    Abort {
        op: Id,
        proposal: Fingerprint,
    },
    Seal {
        key: Object,
        base: Stamp,
        writer: Writer,
    },
    Transfer {
        key: Object,
        base: Stamp,
        writer: Writer,
        to: Instance,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum Error {
    #[error("invalid control record")]
    Invalid,
    #[error("incomplete generation evidence")]
    Pending,
    #[error("incompatible predecessor, operation, observation or writer")]
    Conflict,
    #[error("admission or recovery is incomplete")]
    Isolated,
    #[error("generation capacity exhausted")]
    Capacity,
    #[error("control outcome is unknown; reconcile by operation identity")]
    Unknown,
    #[error("control storage unavailable")]
    Storage,
    #[error("control transport unavailable")]
    Transport,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Active {
    pub plan: Arc<Proposal>,
    custody: Arc<Proof>,
    #[serde(skip)]
    body: Arc<tokio::sync::OnceCell<Arc<Vec<u8>>>>,
    holders: OrdMap<Node, Id>,
    drained: BTreeMap<Node, crate::EffectDrain>,
    applied: BTreeSet<Node>,
    retire: Vec<Id>,
    observed: Option<(Fingerprint, i64)>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Book {
    pub(crate) cluster: Fingerprint,
    voters: BTreeSet<Node>,
    members: OrdMap<Node, Id>,
    /// Use the committed JOIN position, including for objects that do not
    /// change between two clean restarts of their pinned writer.
    joined_at: OrdMap<Node, u64>,
    admissions: OrdMap<Node, u64>,
    pub(crate) last_open: u64,

    retired: OrdMap<Id, Node>,
    recovery: Option<Instance>,
    started: bool,
    root: Option<Fingerprint>,
    anchor: Option<Fingerprint>,
    heads: OrdMap<Object, Stamp>,

    writers: OrdMap<Object, Writer>,
    assignments: OrdMap<Object, Assignment>,
    active: OrdMap<Id, Active>,
    // Share untouched receipts when the persistent B-tree path splits.
    // Large inline records would copy a complete page onto the task stack.
    records: OrdMap<Id, Arc<Receipt>>,
    #[serde(default)]
    pub(crate) incidents: OrdMap<Object, Arc<crate::accountability::Snapshot>>,
    #[serde(default)]
    pub(crate) recovered_operations: OrdMap<Object, Object>,
    #[serde(default)]
    pub(crate) settlements: OrdMap<Object, Arc<crate::recovery::Settlement>>,
    relation_queue: OrdMap<u64, Id>,
    index: OrdMap<Object, BTreeSet<Id>>,
    readers: OrdMap<Object, BTreeSet<Id>>,
    pub(crate) position: u64,
    activated: u64,
    pending_bytes: usize,
}
impl Book {
    pub(crate) fn new(cluster: Fingerprint, voters: BTreeSet<Node>) -> Result<Self, Error> {
        if cluster == ZERO || voters.is_empty() || voters.len() > 256 || voters.contains(&0) {
            return Err(Error::Invalid);
        }
        Ok(Self {
            cluster,
            voters,
            members: OrdMap::new(),
            joined_at: OrdMap::new(),
            admissions: OrdMap::new(),
            last_open: 0,

            retired: OrdMap::new(),
            recovery: None,
            started: false,
            root: None,
            anchor: None,
            heads: OrdMap::new(),

            writers: OrdMap::new(),
            assignments: OrdMap::new(),
            active: OrdMap::new(),
            records: OrdMap::new(),
            recovered_operations: OrdMap::new(),
            settlements: OrdMap::new(),
            incidents: OrdMap::new(),
            relation_queue: OrdMap::new(),
            index: OrdMap::new(),
            readers: OrdMap::new(),
            position: 0,
            activated: 0,
            pending_bytes: 0,
        })
    }
    pub fn recovering(&self) -> Option<Instance> {
        self.recovery
    }
    pub fn admitted(&self, i: Instance) -> bool {
        self.started && self.holds(i)
    }
    pub fn admission(&self, i: Instance) -> Option<u64> {
        self.admitted(i)
            .then(|| self.admissions.get(&i.node).copied())
            .flatten()
    }
    pub fn holder_count(&self) -> usize {
        self.members.len()
    }
    pub fn activation(&self) -> u64 {
        self.activated
    }
    pub fn root(&self) -> Option<Fingerprint> {
        self.root
    }
    pub fn position(&self) -> u64 {
        self.position
    }
    pub fn check_effect(&self, dependencies: &[(Scope, u64)]) -> Result<(), Error> {
        if dependencies.is_empty() || dependencies.len() > MAX_KEYS {
            return Err(Error::Invalid);
        }
        if dependencies
            .iter()
            .any(|(scope, _)| self.index.contains_key(&Object::scope(*scope)))
        {
            return Err(Error::Pending);
        }
        Ok(())
    }
    pub fn active(&self) -> impl Iterator<Item = (&Proposal, &Receipt)> {
        self.active
            .iter()
            .map(|(id, a)| (a.plan.as_ref(), self.records[id].as_ref()))
    }
    /// Watch updates can coalesce. Diff the structurally shared receipt
    /// index, including terminal dispositions, rather than enumerating all
    /// proposals and every local hold on each fragment or background vote.
    pub fn changes_since(&self, prior: &Self) -> Result<BTreeSet<Id>, Error> {
        use im::ordmap::DiffItem;
        if self.cluster != prior.cluster
            || self.voters != prior.voters
            || self.position < prior.position
            || self.activated < prior.activated
        {
            return Err(Error::Isolated);
        }
        let mut changed = BTreeSet::new();
        for item in prior.records.diff(&self.records) {
            let op = match item {
                DiffItem::Add(key, receipt) if receipt.opened > prior.position => key,
                DiffItem::Update {
                    old: (_, old),
                    new: (key, new),
                } if old.proposal == new.proposal
                    && old.opened == new.opened
                    && !old.status.terminal() =>
                {
                    key
                }
                _ => return Err(Error::Isolated),
            };
            changed.insert(*op);
        }
        // Turn changes are independent of this operation's own receipt.
        if self.relation_queue.get_min() != prior.relation_queue.get_min() {
            if let Some(&(_, op)) = self.relation_queue.get_min() {
                changed.insert(op);
            }
        }
        Ok(changed)
    }
    pub fn plan(&self, id: Id) -> Option<&Proposal> {
        self.active.get(&id).map(|v| v.plan.as_ref())
    }
    pub fn drained_by(&self, id: Id, i: Instance) -> bool {
        self.active.get(&id).is_some_and(|a| {
            a.holders.get(&i.node) == Some(&i.boot) && a.drained.contains_key(&i.node)
        })
    }
    pub fn installed_by(&self, id: Id, i: Instance) -> bool {
        self.active
            .get(&id)
            .is_some_and(|a| a.holders.get(&i.node) == Some(&i.boot) && a.applied.contains(&i.node))
    }
    /// Cold archive recovery only. Online delivery uses changes_since.
    pub(crate) fn archive_ids(&self) -> impl Iterator<Item = Id> + '_ {
        self.records.keys().copied()
    }
    pub fn receipt(&self, op: Id) -> Option<Receipt> {
        self.records.get(&op).map(|r| **r)
    }
    pub fn stamp(&self, key: Object) -> Stamp {
        self.heads.get(&key).copied().unwrap_or(Stamp {
            generation: 0,
            digest: self.anchor.unwrap_or(ZERO),
        })
    }
    pub fn assignment(&self, key: Object) -> Option<Assignment> {
        self.assignments.get(&key).copied()
    }
    pub fn writer(&self, key: Object) -> Result<Writer, Error> {
        if let Some(w) = self.writers.get(&key) {
            if self.holds(w.instance) {
                return Ok(*w);
            }
            if self.retired.get(&w.instance.boot) != Some(&w.instance.node) {
                return Err(Error::Isolated);
            }
            // Only a clean Depart and later committed Join of the same
            // pinned owner may renew the instance. SEAL survives restart.
            let boot = *self.members.get(&w.instance.node).ok_or(Error::Isolated)?;
            let epoch = *self
                .joined_at
                .get(&w.instance.node)
                .ok_or(Error::Isolated)?;
            if epoch <= w.epoch {
                return Err(Error::Isolated);
            }
            return Ok(Writer {
                instance: Instance {
                    node: w.instance.node,
                    boot,
                },
                epoch,
                sealed: w.sealed,
            });
        }
        // Stable ordering is fixed by the pinned genesis, never the live set.
        let bucket = u64::from_be_bytes(key.0[..8].try_into().map_err(|_| Error::Invalid)?);
        let node = *self
            .voters
            .iter()
            .nth((bucket % self.voters.len() as u64) as usize)
            .ok_or(Error::Invalid)?;
        let boot = *self.members.get(&node).ok_or(Error::Isolated)?;
        Ok(Writer {
            instance: Instance { node, boot },
            epoch: *self.joined_at.get(&node).ok_or(Error::Isolated)?,
            sealed: false,
        })
    }
    pub(crate) fn retired(&self, i: Instance) -> bool {
        self.retired.get(&i.boot) == Some(&i.node)
    }
    pub(crate) fn holders(&self) -> impl Iterator<Item = Instance> + '_ {
        self.members
            .iter()
            .map(|(&node, &boot)| Instance { node, boot })
    }
    pub(crate) fn holds(&self, i: Instance) -> bool {
        self.members.get(&i.node) == Some(&i.boot)
    }
    pub(crate) fn validate_base(&self, p: &Proposal) -> Result<(), Error> {
        if !self.admitted(p.origin) {
            return Err(Error::Isolated);
        }
        for (&k, &(base, w)) in &p.writes {
            if base != self.stamp(k) || w != self.writer(k)? || w.sealed || !self.holds(w.instance)
            {
                return Err(Error::Conflict);
            }
        }
        if p.reads.iter().any(|(&k, &v)| self.stamp(k) != v) {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    pub(crate) fn apply(&mut self, index: u64, by: Instance, c: Command) -> Result<(), Error> {
        if index <= self.position
            || by.boot.as_bytes() == &[0; 16]
            || !self.voters.contains(&by.node)
        {
            return Err(Error::Invalid);
        }
        // A rejected record still occupies a committed log position. There
        // must never be a partial state transition on a failed predicate.
        let previous_position = self.position;
        self.position = index;
        if matches!(&c,Command::Readmit{through,..} if *through>previous_position) {
            return Err(Error::Conflict);
        }
        if let Command::Applied {
            op,
            proof,
            result,
            edit_outcome,
        } = &c
        {
            if let Some(receipt) = self.records.get(op) {
                if receipt.divergence.is_some() {
                    return Err(Error::Isolated);
                }
                if self
                    .active
                    .get(op)
                    .is_some_and(|a| a.holders.get(&by.node) == Some(&by.boot))
                    && receipt.result.is_some_and(|expected| {
                        expected != *result
                            || receipt.installation != Some(*proof)
                            || receipt.edit_outcome != *edit_outcome
                    })
                {
                    Arc::make_mut(self.records.get_mut(op).ok_or(Error::Isolated)?).divergence =
                        Some((by, *result));
                    return Err(Error::Conflict);
                }
            }
        }
        let mut next = self.clone();
        next.transition(by, c)?;
        *self = next;
        Ok(())
    }
    fn transition(&mut self, by: Instance, c: Command) -> Result<(), Error> {
        if c == Command::Recover {
            if self.members.contains_key(&by.node) || self.retired.contains_key(&by.boot) {
                return Err(Error::Isolated);
            }
            if self.recovery.is_some_and(|other| other != by) || !self.active.is_empty() {
                return Err(Error::Pending);
            }
            self.recovery = Some(by);
            return Ok(());
        }
        if let Command::Join { root, at } = c {
            if self.recovery.is_some_and(|other| other != by) {
                return Err(Error::Pending);
            }
            if root == ZERO
                || at != self.activated
                || self.root.is_some_and(|v| v != root)
                || self.retired.contains_key(&by.boot)
            {
                return Err(Error::Conflict);
            }
            if self.holds(by) {
                return Ok(());
            }
            // Only the exact boot with the committed recovery slot can
            // consume the checkpoint. An ordinary signed JOIN is insufficient.
            if self.recovery != Some(by)
                || self.members.contains_key(&by.node)
                || self.members.values().any(|boot| boot == &by.boot)
                || !self.active.is_empty()
            {
                return Err(Error::Pending);
            }
            self.recovery = None;
            self.members.insert(by.node, by.boot);
            self.joined_at.insert(by.node, self.position);
            self.admissions.insert(by.node, self.position);
            self.root = Some(root);
            self.anchor.get_or_insert(root);
            self.started |= self.members.len() == self.voters.len();
            return Ok(());
        }
        if !self.holds(by) {
            return Err(Error::Isolated);
        }
        match c {
            Command::Recover | Command::Join { .. } => {
                unreachable!()
            }
            Command::Readmit {
                previous,
                through,
                activation,
                root,
            } => {
                if self.admission(by) != Some(previous)
                    || through < previous
                    || through < self.last_open
                    || through < activation
                    || self.activated != activation
                    || self.root != Some(root)
                    || self.active().any(|(_, r)| r.divergence.is_some())
                {
                    return Err(Error::Conflict);
                }
                self.admissions.insert(by.node, self.position);
                Ok(())
            }
            Command::Incident(v) => self.record_incident(by, *v),
            Command::Reconcile(v) => self.settle_dispatch(by, v.result),
            Command::Depart => {
                if !self.active.is_empty() || self.retired.len() >= MAX_RECEIPTS {
                    return Err(Error::Pending);
                }
                self.members.remove(&by.node);
                self.joined_at.remove(&by.node);
                self.admissions.remove(&by.node);
                self.retired.insert(by.boot, by.node);
                Ok(())
            }
            Command::Open { header, custody } => self.open(by, *header, custody),
            Command::Drained {
                op,
                proposal,
                effects,
            } => self.drained(by, op, proposal, effects),
            Command::Try {
                op,
                proposal,
                observation,
                lower_ms,
            } => self.attempt(by, op, proposal, observation, lower_ms),
            Command::Finalize {
                op,
                position,
                observation,
                upper_ms,
            } => self.finalize(by, op, position, observation, upper_ms),
            Command::Applied {
                op,
                proof,
                result,
                edit_outcome,
            } => self.applied(by, op, proof, result, edit_outcome),
            Command::CloseAttempt {
                op,
                proposal,
                position,
            } => {
                let r = self.records.get(&op).ok_or(Error::Conflict)?;
                if self.plan(op).is_none_or(|p| p.origin != by)
                    || r.proposal != proposal
                    || r.conditional != Some(position)
                {
                    return Err(Error::Conflict);
                }
                if r.stopped.is_some() {
                    return Ok(());
                }
                self.stop(op)
            }
            Command::Abort { op, proposal } => self.abort(by, op, proposal),
            Command::Seal { key, base, writer } => {
                if self.writers.len() >= MAX_OBJECTS - MAX_KEYS && !self.writers.contains_key(&key)
                {
                    return Err(Error::Capacity);
                }
                if self.stamp(key) != base
                    || self.writer(key)? != writer
                    || writer.instance != by
                    || writer.sealed
                {
                    return Err(Error::Conflict);
                }
                for op in self.index.get(&key).cloned().unwrap_or_default() {
                    if matches!(self.records[&op].status, EntryStatus::Conditional(_)) {
                        self.stop(op)?;
                    }
                }
                self.writers.insert(
                    key,
                    Writer {
                        sealed: true,
                        ..writer
                    },
                );
                Ok(())
            }
            Command::Transfer {
                key,
                base,
                writer,
                to,
            } => {
                if self.stamp(key) != base
                    || self.writer(key)? != writer
                    || !writer.sealed
                    || writer.instance != by
                    || to == by
                    || !self.admitted(to)
                    || self.index.contains_key(&key)
                    || self.readers.contains_key(&key)
                {
                    return Err(Error::Conflict);
                }
                let assigned = Writer {
                    instance: to,
                    epoch: self.position,
                    sealed: false,
                };
                self.writers.insert(key, assigned);
                self.assignments.insert(
                    key,
                    Assignment {
                        base,
                        previous: writer,
                        assigned,
                    },
                );
                Ok(())
            }
        }
    }

    fn check_capacity(&self, p: &Proposal, bytes: usize) -> Result<(), Error> {
        let (limit, slots, history) = if p.restriction {
            (MAX_BACKLOG, MAX_ACTIVE, MAX_RECEIPTS)
        } else {
            (
                MAX_BACKLOG - RESERVED,
                MAX_ACTIVE - 128,
                MAX_RECEIPTS - 1024,
            )
        };
        let objects = if p.restriction {
            MAX_OBJECTS
        } else {
            MAX_OBJECTS - MAX_KEYS
        };
        if self.writers.len() + p.writes.len() > objects
            && self.writers.len()
                + p.writes
                    .keys()
                    .filter(|k| !self.writers.contains_key(*k))
                    .count()
                > objects
        {
            return Err(Error::Capacity);
        }
        if self.records.len() >= history
            || self.active.len() >= slots
            || self.pending_bytes.saturating_add(bytes) > limit
        {
            return Err(Error::Capacity);
        }
        Ok(())
    }

    pub(crate) fn check_ingress(&self, p: &Proposal) -> Result<(), Error> {
        Self::validate_metadata(p.origin, p)?;
        self.validate_base(p)?;
        self.check_capacity(p, p.material.len())
    }

    pub(crate) fn validate_header(by: Instance, p: &Proposal) -> Result<(), Error> {
        if !p.material.is_empty() {
            return Err(Error::Invalid);
        }
        Self::validate_metadata(by, p)
    }

    fn validate_metadata(by: Instance, p: &Proposal) -> Result<(), Error> {
        if p.origin != by
            || p.id.as_bytes() == &[0; 16]
            || p.actor.as_bytes() == &[0; 16]
            || p.digest == ZERO
            || p.scopes.is_empty()
            || p.scopes.len() > MAX_KEYS
            || p.writes.is_empty()
            || p.reads.len() + p.writes.len() > MAX_KEYS
            || p.expires_ms <= 0
            || p.scopes
                .iter()
                .any(|s| !p.writes.contains_key(&Object::scope(*s)))
            || p.qualification.len() > MAX_KEYS
            || p.qualification
                .windows(2)
                .any(|pair| pair[0].0 >= pair[1].0)
            || p.qualification.iter().any(|(s, _)| {
                !p.reads.contains_key(&Object::scope(*s))
                    && !p.writes.contains_key(&Object::scope(*s))
            })
            || p.scopes.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    fn open(&mut self, by: Instance, p: Proposal, custody: Proof) -> Result<(), Error> {
        Self::validate_header(by, &p)?;
        self.validate_custody(&p, &custody)?;
        let bytes = custody.key.size as usize;
        let fingerprint = custody.key.proposal;
        if let Some(existing) = self.records.get(&p.id) {
            return if existing.proposal == fingerprint {
                Ok(())
            } else {
                Err(Error::Conflict)
            };
        }
        if self.recovery.is_some() {
            return Err(Error::Pending);
        }
        self.validate_base(&p)?;
        self.check_capacity(&p, bytes)?;
        self.validate_edit(&p)?;
        // Tighter facts may not queue behind a conditional slot that they
        // invalidate. The reverse index includes negative predicate reads.
        if p.restriction {
            let touched = p
                .writes
                .keys()
                .flat_map(|k| self.index.get(k).into_iter().chain(self.readers.get(k)))
                .flatten()
                .copied()
                .collect::<BTreeSet<_>>();
            for op in touched {
                if matches!(self.records[&op].status, EntryStatus::Conditional(_)) {
                    self.stop(op)?;
                }
            }
        }
        let submission = p.edit.as_ref().map(|e| Submission {
            actor: p.actor,
            request: e.request,
            action_at: e.action_at,
            chosen: e.chosen,
            supersedes: e.supersedes,
        });
        for (&key, &(_, writer)) in &p.writes {
            self.writers.insert(key, writer);
            self.index.entry(key).or_default().insert(p.id);
        }
        for &key in p.reads.keys() {
            self.readers.entry(key).or_default().insert(p.id);
        }
        self.pending_bytes += bytes;
        self.records.insert(
            p.id,
            Arc::new(Receipt {
                origin: p.origin,
                actor: p.actor,
                kind: p.kind,
                drain_commitment: None,
                opened: self.position,
                submission,
                edit_outcome: None,
                publication: None,
                proposal: fingerprint,
                digest: p.digest,
                status: EntryStatus::Preparing,
                coverage: Coverage::Awaiting,
                conditional: None,
                stopped: None,
                decided: None,
                authorization: None,
                installation: None,
                result: None,
                divergence: None,
            }),
        );
        self.last_open = self.position;
        self.active.insert(
            p.id,
            Active {
                plan: Arc::new(p),
                custody: Arc::new(custody),
                body: Default::default(),
                holders: self.members.clone(),
                drained: BTreeMap::new(),
                applied: BTreeSet::new(),
                observed: None,
                retire: Vec::new(),
            },
        );
        Ok(())
    }
    fn drained(
        &mut self,
        by: Instance,
        op: Id,
        digest: Fingerprint,
        effects: crate::EffectDrain,
    ) -> Result<(), Error> {
        let a = self.active.get_mut(&op).ok_or(Error::Conflict)?;
        let r = Arc::make_mut(self.records.get_mut(&op).ok_or(Error::Conflict)?);
        if r.proposal != digest || a.holders.get(&by.node) != Some(&by.boot) {
            return Err(Error::Conflict);
        }
        // The receipt is also the fixed writer's nomination, signed by the
        // exact instance. No holder can nominate on another writer's behalf.
        if !effects.complete() {
            return Err(Error::Invalid);
        }
        if let Some(previous) = a.drained.get(&by.node) {
            return if *previous == effects {
                Ok(())
            } else {
                Err(Error::Conflict)
            };
        }
        a.drained.insert(by.node, effects);
        if a.drained.len() == a.holders.len() && r.coverage == Coverage::Awaiting {
            r.drain_commitment = Some(
                Sha256::digest(
                    serde_json::to_vec(&(op, digest, r.opened, &a.holders, &a.drained))
                        .map_err(|_| Error::Invalid)?,
                )
                .into(),
            );
            r.coverage = if a.plan.restriction {
                Coverage::Restriction(self.position)
            } else {
                Coverage::Publication(self.position)
            };
            r.status = EntryStatus::Drained;
        }
        Ok(())
    }

    fn check_slot(&self, by: Instance, op: Id) -> Result<(), Error> {
        let a = self.active.get(&op).ok_or(Error::Conflict)?;
        let p = &a.plan;
        if p.origin != by || a.holders != self.members || a.drained.len() != a.holders.len() {
            return Err(Error::Pending);
        }
        self.validate_base(p)?;
        let reviewed = self.companions(p)?;
        let writes = p
            .writes
            .keys()
            .flat_map(|k| self.index.get(k).into_iter().chain(self.readers.get(k)))
            .flatten();
        let reads = p.reads.keys().filter_map(|k| self.index.get(k)).flatten();
        for id in writes.chain(reads) {
            if *id == op || reviewed.binary_search(id).is_ok() {
                continue;
            }
            let other = &self.active[id].plan;
            let state = self.records[id].status;
            // A reader's own unrelated restriction never protects its
            // qualification from revocation. Only its writes can restrict us.
            if p.same_base(other)
                || (other.restriction && p.reads.keys().any(|k| other.writes.contains_key(k)))
                || (p.intersects(other)
                    && (state.decided() || matches!(state, EntryStatus::Conditional(_))))
            {
                return Err(Error::Conflict);
            }
        }
        Ok(())
    }

    fn stop(&mut self, op: Id) -> Result<(), Error> {
        let r = Arc::make_mut(self.records.get_mut(&op).ok_or(Error::Conflict)?);
        if !matches!(r.status, EntryStatus::Conditional(_)) {
            return Err(Error::Conflict);
        }
        r.status = EntryStatus::Drained;
        r.stopped = Some(self.position);
        self.active.get_mut(&op).ok_or(Error::Isolated)?.observed = None;
        Ok(())
    }
    fn attempt(
        &mut self,
        by: Instance,
        op: Id,
        digest: Fingerprint,
        observation: Fingerprint,
        lower_ms: i64,
    ) -> Result<(), Error> {
        self.check_slot(by, op)?;
        let r = Arc::make_mut(self.records.get_mut(&op).ok_or(Error::Conflict)?);
        let a = self.active.get_mut(&op).ok_or(Error::Conflict)?;
        if r.proposal != digest
            || r.status != EntryStatus::Drained
            || r.conditional.is_some()
            || observation == ZERO
            || lower_ms <= 0
            || lower_ms >= a.plan.expires_ms
            || a.plan.expires_ms.saturating_sub(lower_ms) > 60_000
        {
            return Err(Error::Conflict);
        }
        a.observed = Some((observation, lower_ms));
        r.conditional = Some(self.position);
        r.status = EntryStatus::Conditional(self.position);
        Ok(())
    }
    fn finalize(
        &mut self,
        by: Instance,
        op: Id,
        position: u64,
        proof: Fingerprint,
        upper_ms: i64,
    ) -> Result<(), Error> {
        self.check_slot(by, op)?;
        let r = Arc::make_mut(self.records.get_mut(&op).ok_or(Error::Conflict)?);
        let a = &self.active[&op];
        if r.stopped.is_some() || r.conditional != Some(position) {
            return Err(Error::Conflict);
        }
        let (observation, lower) = a.observed.ok_or(Error::Pending)?;
        if r.status != EntryStatus::Conditional(position)
            || observation != proof
            || upper_ms < lower
            || upper_ms >= a.plan.expires_ms
        {
            return Err(Error::Conflict);
        }
        r.authorization = Some(observation);
        r.decided = Some(self.position);
        r.status = EntryStatus::Decided(self.position);
        if r.kind.changes_relations() && self.relation_queue.insert(self.position, op).is_some() {
            return Err(Error::Isolated);
        }
        let retire = self.companions(&a.plan)?;
        self.active.get_mut(&op).ok_or(Error::Conflict)?.retire = retire;
        Ok(())
    }
    /// The shared relation tree has one witnessed predecessor. Independent
    /// effects have already reserved their write/read sets at TRY and do
    /// not have to wait behind that prefix or behind one another.
    pub fn turn(&self, id: Id) -> bool {
        self.records.get(&id).is_some_and(|r| {
            r.divergence.is_none()
                && matches!(r.status, EntryStatus::Decided(_))
                && r.decided.is_some_and(|at| {
                    !r.kind.changes_relations() || self.relation_queue.get_min() == Some(&(at, id))
                })
        })
    }
    fn applied(
        &mut self,
        by: Instance,
        op: Id,
        proof: Fingerprint,
        result: Fingerprint,
        edit_outcome: Option<EditOutcome>,
    ) -> Result<(), Error> {
        if !self.turn(op) {
            return Err(if self.active.contains_key(&op) {
                Error::Pending
            } else {
                Error::Conflict
            });
        }
        let a = self.active.get_mut(&op).ok_or(Error::Conflict)?;
        let r = Arc::make_mut(self.records.get_mut(&op).ok_or(Error::Conflict)?);
        if result == ZERO
            || edit_outcome.is_some() != r.submission.is_some()
            || edit_outcome.is_some_and(|o| !o.valid())
            || proof == ZERO
            || (!r.kind.changes_relations() && result != proof)
            || r.installation
                .map_or(a.plan.origin != by, |known| known != proof)
            || !matches!(r.status, EntryStatus::Decided(_))
            || a.holders.get(&by.node) != Some(&by.boot)
            || r.result.is_some_and(|old| old != result)
        {
            return Err(Error::Conflict);
        }
        // The origin's first independently verified APPLIED commits both
        // commitments. No separate database milestone exists in this log.
        r.installation = Some(proof);
        r.edit_outcome = edit_outcome;
        r.result = Some(result);
        a.applied.insert(by.node);
        if a.applied.len() == a.holders.len() {
            for (&key, &(base, _)) in &a.plan.writes {
                let stamp = Stamp {
                    generation: base.generation.checked_add(1).ok_or(Error::Capacity)?,
                    digest: proof,
                };
                self.heads.insert(key, stamp);
            }
            if r.kind.changes_relations() {
                let first = r.decided.ok_or(Error::Isolated)?;
                if self.relation_queue.remove(&first) != Some(op) {
                    return Err(Error::Isolated);
                }
                self.root = Some(result);
            }
            self.activated = self.position;
            self.settle_edits(op)?;
            self.end(op, EntryStatus::Activated(self.position))?;
        }
        Ok(())
    }
    fn abort(&mut self, by: Instance, op: Id, digest: Fingerprint) -> Result<(), Error> {
        let a = self.active.get(&op).ok_or(Error::Conflict)?;
        let r = self.records.get(&op).ok_or(Error::Conflict)?;
        if a.plan.origin != by || r.proposal != digest || r.status.decided() || a.plan.restriction {
            return Err(Error::Conflict);
        }
        if matches!(r.status, EntryStatus::Conditional(_)) {
            self.stop(op)?;
        }
        self.end(op, EntryStatus::Aborted(self.position))
    }
    fn end(&mut self, op: Id, status: EntryStatus) -> Result<(), Error> {
        let dead = self.active.remove(&op).ok_or(Error::Conflict)?;
        let plan = dead.plan;
        self.pending_bytes -= dead.custody.key.size as usize;
        for (index, keys) in [
            (
                &mut self.index,
                plan.writes.keys().copied().collect::<Vec<_>>(),
            ),
            (&mut self.readers, plan.reads.keys().copied().collect()),
        ] {
            for k in keys {
                let values = index.get_mut(&k).ok_or(Error::Conflict)?;
                values.remove(&op);
                if values.is_empty() {
                    index.remove(&k);
                }
            }
        }
        Arc::make_mut(self.records.get_mut(&op).ok_or(Error::Conflict)?).status = status;
        Ok(())
    }
}
#[cfg(test)]
pub(crate) fn signed_open(
    mut p: Proposal,
    cluster: Fingerprint,
    holders: &[(Instance, ed25519_dalek::SigningKey)],
) -> Command {
    let key = p.seal();
    p.material.clear();
    let copies = holders
        .iter()
        .map(|(holder, signer)| Custody::sign(cluster, key, *holder, signer).unwrap())
        .collect();
    Command::Open {
        header: Box::new(p),
        custody: Proof { key, copies },
    }
}
#[cfg(test)]
mod tests;
