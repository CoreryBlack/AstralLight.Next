//! Explicit, one-time initialization of a fresh unified authorization schema.
//!
//! This is an offline bootstrap owner, not a runtime authorization bypass. An
//! independently reviewed plan names the initial administrator, confirmer,
//! exact rule set and registry. The source facts and their two initial
//! publications are committed in one transaction; ordinary later mutations
//! must go through the governed PolicyEngine path.

use std::time::Duration;

use astral_types::unified_authorization::{AuthorizationId, OwnerScope, TenantScope};
use serde::Deserialize;

mod plan;
mod store;

pub use plan::{UnifiedInitialManifest, UnifiedInitialPlan, UnifiedInitialPreview};
pub use store::{
    apply_unified_initialization, reconcile_unified_initialization, UnifiedInitialReceipt,
};

/// The verifier is sensitive. Deliberately neither Debug nor Serialize.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnifiedInitialSpec {
    pub operation_id: AuthorizationId,
    pub admin_user_id: AuthorizationId,
    pub admin_identity_card_id: AuthorizationId,
    pub admin_user_card_id: AuthorizationId,
    pub tenant_id: AuthorizationId,
    pub confirmer_user_id: AuthorizationId,
    pub confirmer_identity_card_id: AuthorizationId,
    pub credential_id: AuthorizationId,
    pub login_name: String,
    pub password_hash: String,
    pub rule_set_id: AuthorizationId,
    pub binding_id: AuthorizationId,
    pub binding_confirmation_id: AuthorizationId,
    pub change_confirmation_id: AuthorizationId,
    pub rule_version: String,
    pub rule_content: String,
    pub binding_owner_scope: OwnerScope,
    pub binding_tenant_scope: TenantScope,
    pub confirmed_at: i64,
    pub evidence_reference: String,
    pub resources: Vec<UnifiedInitialResource>,
}

#[derive(Clone, Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnifiedInitialResource {
    pub resource: String,
    pub actions: Vec<String>,
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum UnifiedInitialError {
    #[error("initialization plan is invalid or incomplete")]
    Invalid,
    #[error("approved plan or existing initialization conflicts")]
    Conflict,
    #[error("initialization outcome is unknown; reconcile the original plan")]
    Unknown,
}

const MAX_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_RESOURCES: usize = 128;
const MAX_ACTIONS: usize = 2048;
const MAX_INPUT_BYTES: usize = 1024 * 1024;
const SCHEMA_SQL: &str =
    include_str!("../unified-migrations/20261207000001_unified_authorization.sql");
