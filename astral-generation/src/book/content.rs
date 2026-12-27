//! A decision contains the header and verifiable custody of the exact body.
//! Material stays in the independently durable data lane. The local loaded
//! bytes are never part of consensus, snapshot identity or state transitions.
use super::{Book, Error, Fingerprint, Id, Instance, Proposal};
use crate::Roster;
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub(crate) const PART: usize = 64 * 1024;
pub(crate) const MAX_CONTENT: usize = 40 * 1024 * 1024;
pub(super) const MAX_BACKLOG: usize = 64 * 1024 * 1024;
pub(super) const RESERVED: usize = 16 * 1024 * 1024;

pub(crate) mod binary {
    use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD_NO_PAD.encode(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = std::borrow::Cow::<'de, str>::deserialize(d)?;
        if s.len() > (super::MAX_CONTENT * 4).div_ceil(3) {
            return Err(serde::de::Error::custom("oversize material"));
        }
        STANDARD_NO_PAD
            .decode(s.as_bytes())
            .map_err(serde::de::Error::custom)
    }
}

impl Proposal {
    pub(crate) fn seal(&self) -> Address {
        let len = self.material.len();
        let digest = Sha256::digest(&self.material).into();
        Address {
            op: self.id,
            origin: self.origin,
            proposal: self.commitment(len, digest),
            digest,
            size: u32::try_from(len).unwrap_or(u32::MAX),
            restriction: self.restriction,
        }
    }
    #[cfg(test)]
    pub(crate) fn fingerprint(&self) -> Fingerprint {
        self.seal().proposal
    }
    pub(crate) fn commitment(&self, len: usize, digest: Fingerprint) -> Fingerprint {
        let fields = (
            &self.id,
            self.digest,
            self.actor,
            self.kind,
            self.origin,
            &self.scopes,
            &self.qualification,
            &self.writes,
            &self.reads,
            self.restriction,
            &self.edit,
            self.expires_ms,
            len as u64,
            digest,
        );
        Sha256::new()
            .chain_update(b"astral/proposal/v2\0")
            .chain_update(serde_json::to_vec(&fields).expect("fixed canonical proposal fields"))
            .finalize()
            .into()
    }
}

/// This key has the same meaning on the wire, in custody records, and
/// after a checkpoint reload. Including the boot prevents a lost client
/// from earning quorum with an earlier instance's acknowledgements.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Address {
    pub op: Id,
    pub origin: Instance,
    pub proposal: Fingerprint,
    pub digest: Fingerprint,
    pub size: u32,
    pub restriction: bool,
}
impl Address {
    pub fn valid(self) -> bool {
        self.digest != [0; 32]
            && self.proposal != [0; 32]
            && self.op.as_bytes() != &[0; 16]
            && (1..=MAX_CONTENT).contains(&(self.size as usize))
    }
    pub fn matches(self, bytes: &[u8]) -> bool {
        bytes.len() == self.size as usize && Fingerprint::from(Sha256::digest(bytes)) == self.digest
    }
    pub fn binds(self, p: &Proposal) -> bool {
        self.valid()
            && p.id == self.op
            && p.origin == self.origin
            && p.restriction == self.restriction
            && p.material.is_empty()
            && p.commitment(self.size as usize, self.digest) == self.proposal
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Custody {
    pub holder: Instance,
    #[serde(with = "binary")]
    signature: Vec<u8>,
}
impl Custody {
    fn signed_bytes(
        cluster: Fingerprint,
        key: Address,
        holder: Instance,
    ) -> Result<Vec<u8>, Error> {
        serde_json::to_vec(&("astral/body/custody/v2", cluster, key, holder))
            .map_err(|_| Error::Invalid)
    }
    pub fn sign(
        cluster: Fingerprint,
        key: Address,
        holder: Instance,
        signer: &SigningKey,
    ) -> Result<Self, Error> {
        let signature = signer.sign(&Self::signed_bytes(cluster, key, holder)?);
        Ok(Self {
            holder,
            signature: signature.to_bytes().to_vec(),
        })
    }
    pub fn verify(&self, roster: &Roster, key: Address) -> Result<(), Error> {
        roster.verify(
            self.holder.node,
            &Self::signed_bytes(roster.cluster, key, self.holder)?,
            &self.signature,
        )
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Proof {
    pub key: Address,
    pub copies: Vec<Custody>,
}

impl Proof {
    pub fn verify(&self, roster: &Roster, plan: &Proposal) -> Result<(), Error> {
        if !self.key.binds(plan)
            || self.copies.len() != roster.members.len() / 2 + 1
            || self
                .copies
                .windows(2)
                .any(|s| s[0].holder.node >= s[1].holder.node)
            || !self.copies.iter().any(|c| c.holder == plan.origin)
        {
            return Err(Error::Invalid);
        }
        for c in &self.copies {
            c.verify(roster, self.key)?;
        }
        Ok(())
    }
}

impl Book {
    pub(super) fn validate_custody(&self, p: &Proposal, proof: &Proof) -> Result<(), Error> {
        if !proof.key.binds(p)
            || proof.copies.len() != self.voters.len() / 2 + 1
            || proof
                .copies
                .windows(2)
                .any(|s| s[0].holder.node >= s[1].holder.node)
            || !proof.copies.iter().any(|c| c.holder == p.origin)
            || proof.copies.iter().any(|c| !self.holds(c.holder))
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    pub(crate) fn verify_custody(&self, roster: &Roster) -> Result<(), Error> {
        let mut retained = 0usize;
        let mut queue = im::OrdMap::new();
        for (op, a) in &self.active {
            a.custody.verify(roster, &a.plan)?;
            self.validate_custody(&a.plan, &a.custody)?;
            let r = self.receipt(*op).ok_or(Error::Conflict)?;
            if a.plan.id != *op
                || r.proposal != a.custody.key.proposal
                || r.status.terminal()
                || r.origin != a.plan.origin
                || r.kind != a.plan.kind
                || r.digest != a.plan.digest
                || r.actor != a.plan.actor
                || a.holders != self.members
            {
                return Err(Error::Conflict);
            }
            retained = retained
                .checked_add(a.custody.key.size as usize)
                .ok_or(Error::Capacity)?;
            if r.kind.changes_relations()
                && r.status.decided()
                && queue
                    .insert(r.decided.ok_or(Error::Conflict)?, *op)
                    .is_some()
            {
                return Err(Error::Conflict);
            }
        }
        if retained != self.pending_bytes || retained > MAX_BACKLOG || queue != self.relation_queue
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    pub(crate) fn custody(&self, id: Id) -> Option<&Proof> {
        self.active.get(&id).map(|a| a.custody.as_ref())
    }
    pub fn material(&self, id: Id) -> Option<&[u8]> {
        self.active.get(&id)?.body.get().map(|body| body.as_slice())
    }
    /// All immutable publications sharing this active operation share its
    /// single load. Failure or cancellation never publishes a partial value.
    pub(crate) async fn load_once(
        &self,
        key: Address,
        load: impl std::future::Future<Output = Result<crate::store::StoredBody, Error>>,
    ) -> Result<(), Error> {
        let a = self.active.get(&key.op).ok_or(Error::Conflict)?;
        if key != a.custody.key {
            return Err(Error::Conflict);
        }
        a.body
            .get_or_try_init(|| async {
                let body = load.await?;
                if body.address() != key {
                    return Err(Error::Conflict);
                }
                Ok(body.into_bytes())
            })
            .await?;
        Ok(())
    }
}
