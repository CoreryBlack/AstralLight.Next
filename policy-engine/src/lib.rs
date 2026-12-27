//! AstralLight authorization policy engine.
//!
//! `PolicyEngine::evaluate()` is the only formal authorization entry point.
//! Single-node and distributed requests share the DarkStar card evaluator.
//! Distributed calls additionally verify signed, challenge-bound observations.
//! Retired integer policy requests always remain pending without consulting repositories.
//! Both paths fail closed. This crate owns no database, cache, or transport; trusted read and
//! audit owners are injected through the appropriate repository contract.
//!
//! The crate also exposes Rust-native authorization compiler kernels. Their
//! candidate and rebuild APIs are separate from the formal authorization read path.

mod authorization_compiler;
mod condition;
mod data_scope;
#[cfg(any(feature = "e1-observability", test))]
pub mod e1_observation;
mod engine;
mod hit_stats;
/// ORG_SCOPE pure compiler kernel.
mod org_compiler;
mod request_owner;
pub use request_owner::RequestOwner;
pub mod trusted_time;
/// Required governance actions and impact checks; planning never authorizes.
pub mod unified_governance;
/// Candidate local, deny-only request fencing for distributed authorization.
pub mod unified_request_fence;
/// Rule-match planning for the unified model; not an authorization entry point.
pub mod unified_rules;

pub use authorization_compiler::*;
pub use condition::*;
pub use data_scope::*;
pub use engine::*;
pub use hit_stats::*;
pub use org_compiler::*;

pub mod memory_v1_batch;
pub mod memory_v1_batch_plan;
pub mod memory_v1_candidate;
pub mod memory_v1_compound;
pub mod memory_v1_credentialed;
pub mod memory_v1_formal;
mod memory_v1_read_clock;
