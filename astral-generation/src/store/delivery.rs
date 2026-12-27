//! Synchronous, deny-only bridge between the committed prefix and the
//! in-process authority. Never delay Cut behind an executor transaction,
//! a watch receiver or a batched installation. Local failure isolates this
//! process without changing the deterministic Raft result on other members.
use crate::{Book, Command, Error, Id, Instance, Proposal, Receipt};
use policy_engine::unified_request_fence::GenerationOwner;
use std::sync::{Arc, OnceLock};

#[derive(Default, Clone)]
pub(crate) struct Delivery(Arc<OnceLock<(Instance, GenerationOwner)>>);

impl Delivery {
    /// Remains unattached on a non-serving voter. A service must attach once,
    /// before JOIN can make its fresh boot a member of any holder set.
    pub(crate) fn bind(&self, local: Instance, owner: GenerationOwner) -> Result<(), Error> {
        self.0.set((local, owner)).map_err(|_| Error::Conflict)
    }
    pub(crate) fn early(
        &self,
        local: Instance,
        plan: &Proposal,
        proposal: crate::Fingerprint,
    ) -> Result<(), Error> {
        let Some((bound, owner)) = self.0.get() else {
            return Ok(());
        };
        if local != *bound {
            return Err(Error::Isolated);
        }
        let timer = crate::Phase::start("priority_cut", plan.id);
        if owner
            .hold_proposal(plan.id, plan.digest, &plan.scopes, proposal)
            .is_err()
        {
            let _ = owner.fence().isolate();
            tracing::error!(operation=%plan.id,"cannot retain authenticated restriction");
            return Err(Error::Isolated);
        }
        timer.finish();
        Ok(())
    }
    pub(super) fn target(command: &Command) -> Option<Id> {
        match command {
            Command::Open { header: plan, .. } => Some(plan.id),
            Command::Applied { op, .. } => Some(*op),
            _ => None,
        }
    }
    pub(super) fn applied(&self, book: &Book, id: Id) {
        let Some((local, owner)) = self.0.get() else {
            return;
        };
        let Some(receipt) = book.receipt(id) else {
            return;
        };
        // Replays must not reinstall a released cut or advance its generation.
        if (receipt.opened == book.position() || receipt.divergence.is_some())
            && book.admitted(*local)
        {
            if let Some(plan) = book.plan(id) {
                Self::install(owner, plan, &receipt)
            }
        }
    }
    pub(super) fn snapshot(&self, book: &Book) {
        let Some((local, owner)) = self.0.get() else {
            return;
        };
        if book.admitted(*local) {
            for (plan, receipt) in book.active() {
                Self::install(owner, plan, receipt)
            }
        }
    }
    fn install(owner: &GenerationOwner, plan: &Proposal, receipt: &Receipt) {
        let cut = crate::Phase::start("cut_install", plan.id);
        if receipt.divergence.is_some()
            || owner
                .hold_proposal(plan.id, plan.digest, &plan.scopes, receipt.proposal)
                .is_err()
        {
            let _ = owner.fence().isolate();
            tracing::error!(operation=%plan.id,position=receipt.opened,"cannot install committed generation cut");
        } else {
            cut.finish()
        }
    }
}
