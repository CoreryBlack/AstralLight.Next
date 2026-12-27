//! Whole-object editing. The key and predecessor are server-derived. User
//! input may explicitly supersede a submission or confirm a displayed set.
//! Neither action is authority: the caller must first authorize the complete
//! replacement, including its affected scope, as a new governance mutation.
use super::{Book, Change, EntryStatus, Error, Fingerprint, Id, Object, Proposal, Scope, ZERO};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resolution {
    pub epoch: u64,
    pub candidates: Fingerprint,
    pub release: Vec<Id>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Edit {
    pub object: Object,
    pub tenant: Id,
    pub source_hash: Fingerprint,
    pub base: Fingerprint,
    pub scope: Fingerprint,
    pub chosen: Fingerprint,
    pub supersedes: Option<Id>,
    pub resolution: Option<Resolution>,
    pub request: Fingerprint,
    pub action_at: i64,
    /// Only the issuing policy owner may attest that every matching rule
    /// (including DENY and time windows) for the editing actions is unchanged.
    pub unchanged_editor_rules: Option<Fingerprint>,
}

/// Small audit identity retained after the proposals themselves are released.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Submission {
    pub actor: Id,
    pub request: Fingerprint,
    pub action_at: i64,
    pub chosen: Fingerprint,
    pub supersedes: Option<Id>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Review {
    pub epoch: u64,
    pub candidates: Fingerprint,
    pub ids: Vec<Id>,
}

impl Book {
    /// Includes superseded restrictions. There is no wall clock or implicit
    /// winner here. IDs are ordered solely to obtain stable review bytes.
    pub fn review(&self, key: Object) -> Result<Review, Error> {
        self.review_except(key, None)
    }
    fn review_except(&self, key: Object, except: Option<Id>) -> Result<Review, Error> {
        let mut epoch = 0;
        let mut ids = Vec::new();
        let mut digest = Sha256::new()
            .chain_update(b"astral/whole-edit/2\0")
            .chain_update(key.bytes());
        for &id in self.index.get(&key).into_iter().flatten() {
            if Some(id) == except {
                continue;
            }
            let candidate = self.active.get(&id).ok_or(Error::Isolated)?;
            let edit = candidate.plan.edit.as_ref().ok_or(Error::Conflict)?;
            if edit.object != key {
                return Err(Error::Conflict);
            }
            let r = self.records.get(&id).ok_or(Error::Isolated)?;
            digest.update(id.as_bytes());
            digest.update(r.opened.to_be_bytes());
            digest.update(r.proposal);
            epoch = epoch.max(r.opened);
            ids.push(id);
        }
        Ok(Review {
            epoch,
            candidates: digest.finalize().into(),
            ids,
        })
    }
    pub(crate) fn validate_edit(&self, p: &Proposal) -> Result<(), Error> {
        let Some(e) = &p.edit else { return Ok(()) };
        if p.kind != Change::Governance
            || !p.restriction
            || e.base == ZERO
            || e.scope == ZERO
            || e.tenant.as_bytes() == &[0; 16]
            || e.source_hash == ZERO
            || e.chosen == ZERO
            || e.request == ZERO
            || e.action_at <= 0
            || p.writes.len() != 1
            || !p.writes.contains_key(&e.object)
            || !matches!(p.scopes.as_slice(), [Scope::GlobalRuleSet { .. }])
        {
            return Err(Error::Invalid);
        }
        let view = self.review(e.object)?;
        for &id in &view.ids {
            let prior = self.plan(id).ok_or(Error::Isolated)?;
            let previous = prior.edit.as_ref().ok_or(Error::Conflict)?;
            if self.records[&id].status.decided()
                || previous.base != e.base
                || previous.tenant != e.tenant
                || previous.source_hash != e.source_hash
                || prior.writes != p.writes
            {
                return Err(Error::Conflict);
            }
        }
        if let Some(old) = e.supersedes {
            if !view.ids.contains(&old) || self.active[&old].plan.actor != p.actor {
                return Err(Error::Conflict);
            }
        }
        if let Some(resolution) = &e.resolution {
            if resolution.release.is_empty()
                || resolution.release.windows(2).any(|pair| pair[0] >= pair[1])
                || resolution.release.len() > super::MAX_ACTIVE
                || resolution.candidates == ZERO
                || resolution.epoch == 0
            {
                return Err(Error::Invalid);
            }
        }
        Ok(())
    }

    /// Called identically at TRY and FINALIZE. A replacement is never an
    /// implicit permission to retire an earlier, different restriction.
    pub(super) fn companions(&self, p: &Proposal) -> Result<Vec<Id>, Error> {
        let Some(e) = &p.edit else {
            return Ok(Vec::new());
        };
        // T0 remains effective when it also cuts off this editor. Owning
        // the proposal is not an exemption from qualification.
        if p.qualification
            .iter()
            .any(|(s, _)| Object::scope(*s) == e.object)
            && e.unchanged_editor_rules.is_none_or(|proof| proof == ZERO)
        {
            return Err(Error::Conflict);
        }
        let view = self.review_except(e.object, Some(p.id))?;
        if let Some(resolution) = &e.resolution {
            if view.ids != resolution.release
                || view.epoch != resolution.epoch
                || view.candidates != resolution.candidates
            {
                return Err(Error::Conflict);
            }
        }
        for &id in &view.ids {
            let other = &self.active[&id];
            let prior = other.plan.edit.as_ref().ok_or(Error::Conflict)?;
            if prior.supersedes == Some(p.id)
                || prior.scope != e.scope
                || prior.base != e.base
                || (prior.chosen != e.chosen && e.resolution.is_none())
                || other.plan.writes != p.writes
                || self.records[&id].status != EntryStatus::Drained
                || self.records[&id].divergence.is_some()
                || other.holders != self.members
                || other.drained.len() != other.holders.len()
            {
                return Err(Error::Conflict);
            }
        }
        Ok(view.ids)
    }
    /// Only ACTIVATE consumes the exact reviewed set. Different contents
    /// get a supersession receipt, never a business success. Identical
    /// submissions are linked to one publication, with independent evidence
    /// and without adding an extra confirmation to the rule set.
    pub(super) fn settle_edits(&mut self, winner: Id) -> Result<(), Error> {
        let resolution = self
            .active
            .get(&winner)
            .ok_or(Error::Conflict)?
            .retire
            .clone();
        let chosen = self.records[&winner].submission.map(|s| s.chosen);
        for id in resolution {
            let r = std::sync::Arc::make_mut(self.records.get_mut(&id).ok_or(Error::Isolated)?);
            let same = r.submission.map(|s| s.chosen) == chosen;
            r.publication = Some(winner);
            self.end(
                id,
                if same {
                    EntryStatus::Satisfied(self.position)
                } else {
                    EntryStatus::Superseded(self.position)
                },
            )?;
        }
        Ok(())
    }
}
