//! AstralLight authorization policy engine.
//!
//! `PolicyEngine::evaluate()` is the only formal authorization entry point.
//! Current service callers still use V6 published ORG_SCOPE/CARD evidence. The
//! unified request path verifies signed, challenge-bound authority observations.
//! A configured self-context route can evaluate approved bootstrap state;
//! governance changes and remaining business routes are not yet migrated.
//! Both paths fail closed. This crate owns no database, cache, or transport; trusted read and
//! audit owners are injected through the appropriate repository contract.
//!
//! The crate also exposes Rust-native authorization compiler kernels. Their
//! candidate and rebuild APIs are separate from the formal authorization read path.

mod authorization_compiler;
mod circuit_breaker;
mod client;
mod condition;
mod cross_city_conflict;
mod data_scope;
#[cfg(any(feature = "e1-observability", test))]
pub mod e1_observation;
mod engine;
mod hit_stats;
/// ORG_SCOPE admission contract and evidence validation.
pub mod org_admission;
/// ORG_SCOPE pure compiler kernel.
mod org_compiler;
/// Required governance actions and impact checks; planning never authorizes.
pub mod unified_governance;
/// Candidate local, deny-only request fencing for distributed authorization.
pub mod unified_request_fence;
/// Rule-match planning for the unified model; not an authorization entry point.
pub mod unified_rules;

pub use authorization_compiler::*;
pub use circuit_breaker::*;
pub use client::*;
pub use condition::*;
pub use cross_city_conflict::*;
pub use data_scope::*;
pub use engine::*;
pub use hit_stats::*;
pub use org_admission::OrgAuthorityRead;
pub use org_compiler::*;
