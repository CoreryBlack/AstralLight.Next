//! Versioned SDK application, subject and tenant mapping authority.
//!
//! Signed records are not themselves a policy decision, a live session or a
//! durable commit. The service must use a pinned signer, checked writer and
//! complete same-transaction audit before using a mapping in a policy capture.

mod deployment;
mod locked;
mod model;
mod privileges;
mod reader;
mod reconcile;
mod recovery_proof;
mod rows;
mod schema;
mod schema_inspection;
mod source_locks;
mod stage;
mod store;
mod transition;
pub use deployment::{
    verify_sdk_mapping_deployment, SdkMappingDeploymentError, SdkMappingDeploymentPlan,
    SdkMappingDeploymentScope, SdkMappingSignedDeployment, VerifiedSdkMappingDeployment,
    MAX_SDK_MAPPING_DEPLOYMENT_BYTES,
};
pub use locked::{lock_sdk_mapping_scope, LockedSdkMappingScope, SdkMappingWriteError};
pub use model::{
    ReplicaProvider, SdkMappingAdmission, SdkMappingAdmissionError, SdkMappingAdmissionVerifier,
    SdkMappingKind, SdkMappingRecord, SdkMappingState, SdkMappingValue, SignedSdkMappingAdmission,
    VerifiedSdkMapping,
};
pub use privileges::{
    verify_sdk_mapping_writer_privileges, verify_sdk_mapping_writer_privileges_in_tx,
    SdkMappingPrivilegeError, SdkMappingWriterPrincipal,
};
pub use reader::{
    capture_unified_sdk_mappings, capture_unified_sdk_mappings_in_transaction, SdkMappingCapture,
    SdkMappingCaptureError, SdkMappingCaptureInput,
};
pub use reconcile::{
    reconcile_sdk_mapping, SdkMappingCommitReceipt, SdkMappingReconcileExpectation,
};
pub(crate) use recovery_proof::{verify_sdk_mapping_recovery_snapshot, MappingRecoveryCounts};
pub use schema::{verify_unified_sdk_mapping_schema, UnifiedSdkMappingSchemaError};
pub use schema_inspection::{
    inspect_sdk_mapping_trigger_absence, SdkMappingTriggerObservation,
    SdkMappingTriggerObservationError,
};
pub use source_locks::{lock_unified_sdk_mapping_sources_in_transaction, LockedSdkMappingSources};
pub use stage::{stage_sdk_mapping, StagedSdkMapping};
pub use store::{SdkMappingStore, SdkMappingStoreError};
pub use transition::{SdkMappingAction, SdkMappingTransition};

#[cfg(test)]
mod tests;

/// Candidate facts scoped to the business transaction. Authority is always
/// re-established by the policy engine from the bound request.
pub trait SdkActor<'db> {
    fn actor(&self) -> astral_types::unified_authorization::CandidateIdentity;
    fn token(&self) -> policy_engine::unified_rules::CandidateTokenSession;
    fn rule_sets(&self) -> &[astral_types::unified_authorization::AuthorizationId];
    fn transaction(&mut self) -> &mut sqlx::Transaction<'db, sqlx::MySql>;
}
impl<'db> SdkActor<'db> for crate::unified_candidate::LockedAuthenticatedActorPolicyScope<'_, 'db> {
    fn actor(&self) -> astral_types::unified_authorization::CandidateIdentity {
        self.actor()
    }
    fn token(&self) -> policy_engine::unified_rules::CandidateTokenSession {
        self.token()
    }
    fn rule_sets(&self) -> &[astral_types::unified_authorization::AuthorizationId] {
        self.rule_sets()
    }
    fn transaction(&mut self) -> &mut sqlx::Transaction<'db, sqlx::MySql> {
        self.transaction()
    }
}
