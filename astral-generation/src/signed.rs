use crate::{Command, Error, Fingerprint, Instance};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
pub(crate) mod frame;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Roster {
    pub(crate) cluster: Fingerprint,
    pub(crate) members: BTreeMap<u64, [u8; 32]>,
}

impl Roster {
    /// Construction outside this crate always goes through the same canonical
    /// member pins as session fencing and the external execution boundary.
    pub fn from_membership(
        membership: &astral_types::unified_authorization::FenceMembership,
    ) -> Self {
        Self {
            cluster: *membership.digest(),
            members: membership
                .members()
                .iter()
                .enumerate()
                .map(|(n, m)| (n as u64 + 1, *m.verification_key()))
                .collect(),
        }
    }
    pub(crate) fn validate(&self) -> Result<(), Error> {
        let mut seen = BTreeSet::new();
        if self.members.is_empty()
            || self.members.len() > 256
            || self.cluster == [0; 32]
            || self.members.iter().any(|(&id, bytes)| {
                id == 0
                    || !seen.insert(bytes)
                    || !VerifyingKey::from_bytes(bytes).is_ok_and(|v| !v.is_weak())
            })
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    pub(crate) fn verify(&self, id: u64, message: &[u8], signature: &[u8]) -> Result<(), Error> {
        let key = VerifyingKey::from_bytes(self.members.get(&id).ok_or(Error::Invalid)?)
            .map_err(|_| Error::Invalid)?;
        let sig = Signature::from_slice(signature).map_err(|_| Error::Invalid)?;
        key.verify_strict(message, &sig).map_err(|_| Error::Invalid)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Record {
    pub by: Instance,
    pub command: Command,
    signature: Vec<u8>,
}

impl Record {
    fn message(cluster: &Fingerprint, by: Instance, c: &Command) -> Result<Vec<u8>, Error> {
        serde_json::to_vec(&("astral/control/command/v2", cluster, by, c))
            .map_err(|_| Error::Invalid)
    }
    pub fn sign(
        roster: &Roster,
        by: Instance,
        key: &SigningKey,
        command: Command,
    ) -> Result<Self, Error> {
        let msg = Self::message(&roster.cluster, by, &command)?;
        let signature = key.sign(&msg).to_bytes().to_vec();
        Ok(Self {
            by,
            command,
            signature,
        })
    }
    pub fn verify(&self, roster: &Roster) -> Result<(), Error> {
        if let Command::Reconcile(v) = &self.command {
            v.verify(roster)?;
        }
        if let Command::Open { header, custody } = &self.command {
            custody.verify(roster, header)?;
        }
        roster.verify(
            self.by.node,
            &Self::message(&roster.cluster, self.by, &self.command)?,
            &self.signature,
        )
    }
}
