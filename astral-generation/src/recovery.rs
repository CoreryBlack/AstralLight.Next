//! Evidence-only recovery. A peer can settle a disputed observation, never
//! impersonate the original holder, issue a drain, or execute the operation.
use crate::{
    archive::VerifiedFact, Book, Command, Control, Error, Fingerprint, Instance, Object, Roster,
};
use astral_types::unified_authorization::CandidateIdentity;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Arc;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Dispatch {
    pub app: String,
    pub operation: String,
    pub actor: CandidateIdentity,
    pub operation_digest: Fingerprint,
    pub request_digest: Fingerprint,
    pub result_digest: Fingerprint,
    pub writer: Fingerprint,
}
pub enum Effect {
    Intent(Box<Dispatch>),
    Outcome(bool),
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settlement {
    pub owner: Instance,
    pub executor: CandidateIdentity,
    pub operation_slot: Object,
    pub sequence: u64,
    pub key: Fingerprint,
    pub message: Fingerprint,
    pub by: Instance,
    pub committed: bool,
    pub position: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Observation {
    pub(crate) result: Settlement,
    #[serde(with = "crate::book::binary")]
    frame: Vec<u8>,
}
impl Observation {
    pub(crate) fn verify(&self, roster: &Roster) -> Result<Dispatch, Error> {
        let r = &self.result;
        let (_, owner, key, sequence, binding) =
            VerifiedFact::dispatch(roster, &hex::encode(r.message), &self.frame)?;
        if (owner, key, sequence) != (r.owner, r.key, r.sequence)
            || r.position != 0
            || r.operation_slot != Dispatch::slot(&binding.writer, &binding.app, &binding.operation)
            || r.executor != binding.actor
            || binding.key() != key
        {
            return Err(Error::Conflict);
        }
        Ok(binding)
    }
}
impl Dispatch {
    /// Same namespace as the receiver UNIQUE key. A new nonce, session,
    /// signature or operation body cannot change this incident slot.
    pub fn slot(writer: &Fingerprint, app: &str, operation: &str) -> Object {
        let digest = Sha256::new()
            .chain_update(writer)
            .chain_update((app.len() as u64).to_be_bytes())
            .chain_update(app)
            .chain_update(operation)
            .finalize();
        Object::new(b"sdk/incident/operation", &digest)
    }
    pub(crate) fn key(&self) -> Fingerprint {
        Self::effect_key(&self.operation_digest, &self.request_digest)
    }
    pub fn effect_key(operation: &Fingerprint, request: &Fingerprint) -> Fingerprint {
        Sha256::new()
            .chain_update(b"astral/sdk/effect/v1")
            .chain_update(operation)
            .chain_update(request)
            .finalize()
            .into()
    }
}
impl Book {
    pub(crate) fn settle_dispatch(&mut self, by: Instance, mut r: Settlement) -> Result<(), Error> {
        if by != r.by
            || !self.admitted(by)
            || !self.admitted(r.owner)
            || r.position != 0
            || r.sequence == 0
        {
            return Err(Error::Isolated);
        }
        let slot = Object::new(b"sdk/recovery", &r.key);
        if self.settlements.contains_key(&slot)
            || self.recovered_operations.contains_key(&r.operation_slot)
        {
            return Err(Error::Conflict);
        }
        if self.settlements.len() >= crate::book::MAX_RECEIPTS {
            return Err(Error::Capacity);
        }
        r.position = self.position;
        self.recovered_operations.insert(r.operation_slot, slot);
        self.settlements.insert(slot, Arc::new(r));
        Ok(())
    }
    pub fn check_unreconciled(&self, operation: Object) -> Result<(), Error> {
        if self.recovered_operations.contains_key(&operation) {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    pub fn settlement(&self, key: &Fingerprint) -> Option<&Settlement> {
        self.settlements
            .get(&Object::new(b"sdk/recovery", key))
            .map(AsRef::as_ref)
    }
}

impl Control {
    /// Trusted adapter only. Read the original UNIQUE insertion on the
    /// pinned writer. Unknown reads never produce a replicated observation.
    pub async fn reconcile_dispatch<F, Fut>(
        &self,
        id: &str,
        wire: &[u8],
        read: F,
    ) -> Result<Settlement, Error>
    where
        F: FnOnce(Dispatch) -> Fut,
        Fut: std::future::Future<Output = Result<bool, Error>>,
    {
        let c = self.cluster();
        let (fact, owner, key, sequence, binding) =
            VerifiedFact::dispatch(c.archive_roster(), id, wire)?;
        // A leadership change suspends serving admission. This read-only
        // observation needs current membership and a majority prefix, never
        // a serving lease or the missing holder's release.
        let before = c.barrier().await?;
        if binding.key() != key
            || !before.admitted(owner)
            || !before.admitted(c.instance())
            || fact.position > before.position()
        {
            return Err(Error::Conflict);
        }
        let executor = binding.actor;
        let operation_slot = Dispatch::slot(&binding.writer, &binding.app, &binding.operation);
        let committed = read(binding).await?;
        let by = c.instance();
        let message = fact.message;
        let matches = |r: &Settlement| {
            (r.owner, r.sequence, r.message, r.committed) == (owner, sequence, message, committed)
        };
        let book = c.barrier().await?;
        if !book.admitted(by) || !book.admitted(owner) {
            return Err(Error::Isolated);
        }
        if let Some(r) = book.settlement(&key) {
            return if matches(r) {
                Ok(r.clone())
            } else {
                Err(Error::Conflict)
            };
        }
        book.check_unreconciled(operation_slot)?;
        let result = Settlement {
            operation_slot,
            executor,
            owner,
            sequence,
            key,
            message,
            by,
            committed,
            position: 0,
        };
        let proposal = c
            .propose(Command::Reconcile(Box::new(Observation {
                result,
                frame: wire.to_vec(),
            })))
            .await;
        match proposal {
            Ok(_) | Err(Error::Conflict | Error::Unknown) => {}
            Err(e) => return Err(e),
        }
        let book = c.barrier().await?;
        let r = book.settlement(&key).ok_or(Error::Unknown)?;
        if !matches(r) {
            return Err(Error::Conflict);
        }
        Ok(r.clone())
    }
}

#[cfg(feature = "test-support")]
pub mod probe {
    use super::*;
    use std::sync::{OnceLock, Weak};
    use tokio::sync::mpsc;
    pub enum Event {
        Attached(Weak<Control>),
        Confirmed(String, Vec<u8>),
    }
    pub(super) static SINK: OnceLock<mpsc::Sender<Event>> = OnceLock::new();
    pub fn subscribe() -> mpsc::Receiver<Event> {
        let (tx, rx) = mpsc::channel(8);
        assert!(SINK.set(tx).is_ok());
        rx
    }
    pub(crate) fn attached(control: &Arc<Control>) {
        if let Some(tx) = SINK.get() {
            let _ = tx.try_send(Event::Attached(Arc::downgrade(control)));
        }
    }
}
#[cfg(feature = "test-support")]
pub(crate) fn observe_intent(roster: &Roster, id: &str, wire: &[u8]) -> Option<impl FnOnce()> {
    let tx = probe::SINK.get()?;
    let (fact, ..) = VerifiedFact::dispatch(roster, id, wire).ok()?;
    let event = probe::Event::Confirmed(id.to_owned(), fact.wire);
    Some(move || {
        let _ = tx.try_send(event);
    })
}
