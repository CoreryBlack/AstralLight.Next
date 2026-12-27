//! A bounded, incident-local evidence journal. Membership signs the observation,
//! not the organizational mandate. No event here grants permissions, releases
//! HOLD, replaces a holder acknowledgement or retries a business operation.
use crate::{Book, Command, Control, Error, Fingerprint, Instance, Object};
use astral_types::unified_authorization::CandidateIdentity as Principal;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Loss {
    Offline,
    MandateWithdrawn,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Event {
    Designate {
        reviewer: Principal,
        due: u64,
        backups: Box<[Principal; 2]>,
        risk: Principal,
        closer: Principal,
    },
    Unavailable(Loss),
    Escalate,
    Offer,
    Accept,
    Verify,
    AcceptResidual {
        review_due: u64,
        rationale: Fingerprint,
    },
    CloseReview,
    LateEvidence {
        occurred: u64,
        discovered: u64,
        digest: Fingerprint,
    },
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub dispatch: Fingerprint,
    pub previous: Fingerprint,
    pub actor: Principal,
    pub cutoff: u64,
    pub decided: u64,
    pub event: Event,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub head: Fingerprint,
    pub revision: u64,
    pub position: u64,
    pub reporting_node: Instance,
    pub dispatch: Fingerprint,
    pub last: Entry,
    pub due: u64,
    pub original: Principal,
    pub backups: [Principal; 2],
    pub risk: Principal,
    pub closer: Principal,
    pub residual_due: Option<u64>,
    pub rationale: Option<Fingerprint>,
    pub owner: Option<Principal>,
    pub loss: Option<Loss>,
    pub offered: bool,
    pub escalated: bool,
    pub overdue: bool,
    pub verifier: Option<Principal>,
    pub residual: Option<Principal>,
    pub closed_by: Option<Principal>,
    pub reviews: u64,
    pub late: Option<Fingerprint>,
}

impl Snapshot {
    fn advance(
        &mut self,
        executor: Principal,
        entry: Entry,
        by: Instance,
        position: u64,
    ) -> Result<(), Error> {
        let actor = entry.actor;
        if self.head != entry.previous
            || self.dispatch != entry.dispatch
            || entry.cutoff == 0
            || entry.cutoff > entry.decided
            || entry.cutoff < self.last.decided
            || !executor.independent_in_same_tenant(&actor)
        {
            return Err(Error::Conflict);
        }
        let original = self.revision == 0 || !self.original.independent_in_same_tenant(&actor);
        let independent = |a: Principal| a.independent_in_same_tenant(&actor);
        let participant = self.owner == Some(actor);
        let open = self.closed_by.is_none();
        let resolver = self.owner.is_some() && !self.offered;
        let separate = self.owner.is_some_and(independent)
            && self.verifier.is_none_or(independent)
            && self.residual.is_none_or(independent);
        match &entry.event {
            Event::Designate {
                reviewer,
                due,
                backups,
                risk,
                closer,
            } if self.revision == 0
                && *due > entry.decided
                && *reviewer == actor
                && independent(*risk)
                && independent(*closer)
                && risk.independent_in_same_tenant(closer)
                && [risk, closer].into_iter().all(|p| {
                    p.independent_in_same_tenant(&executor)
                        && backups.iter().all(|b| b.independent_in_same_tenant(p))
                })
                && backups[0].independent_in_same_tenant(&backups[1])
                && backups
                    .iter()
                    .all(|p| independent(*p) && p.independent_in_same_tenant(&executor)) => {}
            Event::Unavailable(reason)
                if open
                    && self.loss.is_none()
                    && self.backups.contains(&actor)
                    && self.verifier.is_none() =>
            {
                self.loss = Some(*reason);
                self.owner = None;
            }
            Event::Escalate
                if open
                    && self.owner.is_none()
                    && entry.decided > self.due
                    && !self.escalated
                    && self.backups.contains(&actor) =>
            {
                self.escalated = true;
            }
            Event::Offer
                if open
                    && self.owner.is_none()
                    && !self.offered
                    && self.backups.contains(&actor) =>
            {
                self.offered = true;
            }
            Event::Accept
                if open
                    && self.owner.is_none()
                    && self.offered
                    && self.backups.contains(&actor)
                    && !original =>
            {
                self.offered = false;
                self.owner = Some(actor);
            }
            Event::Verify if open && resolver && self.verifier.is_none() && participant => {
                self.verifier = Some(actor)
            }
            Event::AcceptResidual {
                review_due,
                rationale,
            } if open
                && actor == self.risk
                && *review_due > entry.decided
                && *rationale != [0; 32]
                && resolver
                && self.verifier.is_some()
                && self.residual.is_none()
                && separate
                && !original =>
            {
                self.residual_due = Some(*review_due);
                self.rationale = Some(*rationale);
                self.residual = Some(actor)
            }
            Event::CloseReview
                if open
                    && actor == self.closer
                    && self.residual_due.is_some_and(|d| entry.decided < d)
                    && resolver
                    && self.verifier.is_some()
                    && self.residual.is_some()
                    && separate
                    && !original =>
            {
                self.closed_by = Some(actor)
            }
            Event::LateEvidence {
                occurred,
                discovered,
                digest,
            } if !open
                && participant
                && *occurred > 0
                && *occurred <= *discovered
                && *discovered > self.last.decided
                && *discovered <= entry.cutoff
                && entry.cutoff > self.last.decided
                && *digest != [0; 32]
                && self.late != Some(*digest) =>
            {
                self.late = Some(*digest);
                self.verifier = None;
                self.residual = None;
                self.residual_due = None;
                self.rationale = None;
                self.closed_by = None;
                self.reviews = self.reviews.checked_add(1).ok_or(Error::Capacity)?;
            }
            _ => return Err(Error::Conflict),
        }
        self.overdue |= entry.decided > self.due;
        self.revision = self.revision.checked_add(1).ok_or(Error::Capacity)?;
        self.position = position;
        self.reporting_node = by;
        self.last = entry;
        self.head = [0; 32];
        self.head = Sha256::digest(
            serde_json::to_vec(&("astral/review/v1", &self)).map_err(|_| Error::Invalid)?,
        )
        .into();
        Ok(())
    }
}

impl Book {
    pub fn incident(&self, key: &Fingerprint) -> Option<&Snapshot> {
        self.incidents
            .get(&Object::new(b"review", key))
            .map(AsRef::as_ref)
    }
    pub(crate) fn record_incident(&mut self, by: Instance, e: Entry) -> Result<(), Error> {
        let r = self.settlement(&e.dispatch).ok_or(Error::Pending)?;
        let executor = r.executor;
        let slot = Object::new(b"review", &e.dispatch);
        let mut next = if let Some(before) = self.incidents.get(&slot) {
            before.as_ref().clone()
        } else {
            let Event::Designate {
                reviewer,
                due,
                backups,
                risk,
                closer,
            } = &e.event
            else {
                return Err(Error::Conflict);
            };
            let mut init = e.clone();
            init.decided = 0;
            Snapshot {
                head: [0; 32],
                revision: 0,
                position: 0,
                reporting_node: by,
                dispatch: e.dispatch,
                last: init,
                due: *due,
                original: *reviewer,
                backups: **backups,
                risk: *risk,
                closer: *closer,
                residual_due: None,
                rationale: None,
                owner: Some(*reviewer),
                loss: None,
                offered: false,
                escalated: false,
                overdue: false,
                verifier: None,
                residual: None,
                closed_by: None,
                reviews: 1,
                late: None,
            }
        };
        next.advance(executor, e, by, self.position())?;
        self.incidents.insert(slot, Arc::new(next));
        Ok(())
    }
}
impl Control {
    /// Called only by a trusted evidence adapter. Claims are incident
    /// observations, never an assertion of production role assignment.
    pub async fn append_incident(&self, e: Entry) -> Result<Snapshot, Error> {
        let c = self.cluster();
        let key = e.dispatch;
        let position = c.propose(Command::Incident(Box::new(e))).await?;
        let book = c.book();
        let snapshot = book.incident(&key).ok_or(Error::Unknown)?;
        if snapshot.position != position {
            return Err(Error::Unknown);
        }
        Ok(snapshot.clone())
    }
}
