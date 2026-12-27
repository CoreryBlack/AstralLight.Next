//! Generation protocol. Business authorization stays in PolicyEngine.
#![forbid(unsafe_code)]
use std::io::Cursor;
pub mod archive;
mod book;
mod cluster;
mod control;
mod issuer;
mod lifecycle;
pub use issuer::SessionTransition;
pub mod local;
pub use lifecycle::Lifecycle;
mod phase;
pub use phase::Phase;
pub mod mutation;
pub use cluster::{Cluster, Transport};
pub use control::{request_control, Control, Intent, Registration};
mod clock;
mod data;
mod network;
mod priority;
mod signed;
mod store;
pub(crate) use book::Command;
pub use policy_engine::unified_request_fence::EffectDrain;
#[cfg(test)]
fn empty_drain() -> EffectDrain {
    EffectDrain {
        through: 0,
        admitted: 0,
        committed: 0,
        aborted: 0,
        commitment: [42; 32],
    }
}
pub use book::{Assignment, Edit, Resolution, Review, Submission, Writer};
pub use book::{
    Book, Change, EditOutcome, EntryStatus, Error, Fingerprint, Instance, Object, Proposal,
    Receipt, Stamp,
};
pub use clock::{Clock, TimeWindow};
pub use signed::Roster;

pub type Id = astral_types::unified_authorization::AuthorizationId;
pub type Scope = policy_engine::unified_request_fence::LocalFenceScope;

openraft::declare_raft_types!(
    pub(crate) Config:
        D = signed::Record,
        R = Result<(),Error>,
);

pub mod recovery;

pub mod accountability;
