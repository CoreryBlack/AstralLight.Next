//! Request-local observation of a completed intent commit. This carries no
//! decision or grant. Only the registering node may signal it, after fsync.
use crate::{Change, Control, Id, Proposal, Scope};
use std::{cell::RefCell, future::Future, sync::Arc, time::Instant};
use tokio::sync::oneshot;

pub struct Accepted {
    pub operation: Id,
    pub restriction: bool,
}
tokio::task_local! {
    static REQUEST: RefCell<Option<oneshot::Sender<Accepted>>>;
}
pub async fn observe<F: Future>(sender: oneshot::Sender<Accepted>, handler: F) -> F::Output {
    REQUEST.scope(RefCell::new(Some(sender)), handler).await
}
pub(crate) struct Listener {
    sender: oneshot::Sender<Accepted>,
    control: std::sync::Weak<Control>,
    deadline: Instant,
}
impl Listener {
    pub(crate) fn capture(plan: &Proposal, deadline: Instant) -> Option<Self> {
        if !(plan.kind == Change::Governance
            || (plan.kind == Change::Creation
                && plan
                    .scopes
                    .iter()
                    .any(|s| matches!(s, Scope::GlobalRuleSet { .. }))))
        {
            return None;
        }
        let control = crate::request_control()?;
        if control.cluster().instance() != plan.origin {
            return None;
        }
        Some(Self {
            sender: REQUEST.try_with(|s| s.borrow_mut().take()).ok()??,
            control: Arc::downgrade(&control),
            deadline,
        })
    }
    pub(crate) fn committed(self, plan: &Proposal) {
        let Some(control) = self.control.upgrade() else {
            return;
        };
        let Ok(book) = control.admitted() else { return };
        if book.validate_base(plan).is_err()
            || book.validate_edit(plan).is_err()
            || book.receipt(plan.id).is_some()
        {
            return;
        }
        let depends = plan
            .qualification
            .iter()
            .map(|(s, _)| *s)
            .collect::<Vec<_>>();
        let Ok(held) = control.owner().observe(plan.id, plan.digest, &depends) else {
            return;
        };
        if held.dependencies() != plan.qualification
            || control.owner().fence().recheck(&held).is_err()
            || Instant::now() >= self.deadline
            || control
                .clock()
                .now()
                .is_none_or(|w| w.upper_us.saturating_add(999) / 1000 >= plan.expires_ms)
            || !control.is_ready()
        {
            return;
        }
        let _ = self.sender.send(Accepted {
            operation: plan.id,
            restriction: plan.restriction,
        });
    }
}
