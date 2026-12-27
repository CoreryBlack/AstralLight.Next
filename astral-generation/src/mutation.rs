//! Identity, card, rule-set creation and SDK mapping share one preflight protocol. Release the preflight
//! transaction before quorum work. A separate locked transaction checks the
//! exact operation again and performs the one durable mutation.
use crate::Control;
use crate::{Change, Error, Id, Intent, Scope};
use policy_engine::UnifiedMutationCandidate;
use sha2::{Digest, Sha256};
use std::time::Instant;

pub enum Pass<T> {
    Authorized(Vec<UnifiedMutationCandidate>),
    Staged(T),
}

pub struct ChangeRequest<'a> {
    pub id: Id,
    pub digest: [u8; 32],
    pub actor: Id,
    pub deadline: Instant,
    pub material: &'a [u8],
    pub scopes: Vec<Scope>,
    pub kind: Change,
}
impl Control {
    pub async fn decide_mutation(
        &self,
        req: ChangeRequest<'_>,
        candidates: Vec<UnifiedMutationCandidate>,
    ) -> Result<(), Error> {
        self.decide_candidate(req, candidates, None).await
    }
    pub async fn decide_candidate(
        &self,
        req: ChangeRequest<'_>,
        candidates: Vec<UnifiedMutationCandidate>,
        edit: Option<crate::Edit>,
    ) -> Result<(), Error> {
        if edit.is_some() && req.kind != Change::Governance {
            return Err(Error::Invalid);
        }
        let mut observations = Vec::new();
        let mut valid_until = i64::MAX;
        let mut approvals = Sha256::new().chain_update(b"astral/preflight/v2\0");
        for candidate in &candidates {
            let obs = candidate.local_fence_observation().ok_or(Error::Isolated)?;
            observations.push(obs);
            valid_until = valid_until.min(candidate.valid_until());
            approvals.update(candidate.request_digest());
            approvals.update(candidate.evidence_digest());
        }
        let digest = approvals.finalize().into();
        if candidates.is_empty()
            || Instant::now() >= req.deadline
            || candidates.iter().any(|v| v.remaining().is_none())
        {
            return Err(Error::Pending);
        }
        let intent = Intent {
            id: req.id,
            digest: req.digest,
            actor: req.actor,
            kind: req.kind,
            scopes: req.scopes,
            observations,
            material: req.material.to_vec(),
            restriction: matches!(req.kind, Change::Mapping | Change::Governance),
            deadline: req.deadline,
            valid_until,
        };
        let registration = match edit {
            Some(edit) => self.restrict_edit(intent, edit),
            None => self.restrict(intent),
        }?;
        // The holder now owns each exact preflight generation. Keeping its
        // old eager readers here would make a self-revocation wait on itself.
        let windows = candidates
            .into_iter()
            .map(UnifiedMutationCandidate::into_preflight_window)
            .collect::<Vec<_>>();
        registration.dispatch(true).await?;
        let current =
            || (Instant::now() < req.deadline && windows.iter().all(|w| w())).then_some(digest);
        self.decide(req.id, req.deadline, current).await
    }
    pub async fn complete_mutation(
        &self,
        op: Id,
        digest: [u8; 32],
        proof: [u8; 32],
        deadline: Instant,
    ) -> Result<(), Error> {
        // New writes and reconciliation have the same input: a proof read
        // from the independently verified original rows. A prior COMMIT may
        // have succeeded while its installation acknowledgement was lost. Never run the
        // business transaction a second time to fill that gap.
        tokio::time::timeout_at(deadline.into(), async {
            self.confirm_persistence(op, digest, proof).await?;
            self.await_visible(op, deadline).await
        })
        .await
        .map_err(|_| Error::Unknown)?
    }
}
