//! Transport-independent unified authorization model.
//!
//! Parsing an identifier, rule or rule-set version proves only its syntax and,
//! where applicable, content integrity. It does not prove identity, confirmation,
//! durable publication, freshness or authorization. The formal engine and its
//! authoritative repository must establish those facts independently.

mod atomic_commit;
mod binding;
mod confirmation;
mod confirmation_revocation;
mod facts;
mod governance;
mod governance_admission;
mod governance_batch;
mod governance_fence;
mod governance_material;
mod id;
mod publication;
mod read_audit;
mod registry;
mod rule;
mod rule_delta;
pub use rule_delta::{RuleDelta, SignedRuleDelta};
mod session_fence;
mod witness;

pub use atomic_commit::{
    witness_governance_identity_digest, witness_governance_mutation_digest, AtomicCommitPlan,
    AtomicCommitPlanError, AtomicScopeChange, AtomicScopeCommitment,
};
pub use binding::{
    validate_card_binding_rows, BindingLayer, BindingRecord, BindingRowsError, Removal,
};
pub use confirmation::{
    classify_binding_confirmations, classify_rule_set_change_confirmations,
    confirmation_timeline_valid_at, parse_confirmation_time, BindingConfirmationState,
    RuleSetChangeConfirmationState,
};
pub use confirmation_revocation::{
    prepare_binding_confirmation_revocation, BindingConfirmationRevocationCandidate,
    BindingConfirmationRevocationError, BindingConfirmationRevocationInput,
};
pub use facts::{
    validate_card_references, BindingConfirmationRecord, CardReferenceError, IdentityCardRecord,
    LifecycleState, RuleSetChangeConfirmationRecord, RuleSetRecord, RuleSetState,
    RuleSetVersionMetadata, RuleSetVersionRecord, RuleVersionRead, TenantRecord, UserCardRecord,
    UserCardState, UserRecord,
};
pub use governance::{
    binding_confirmation_set_digest, ExpectedBindingSet, ExpectedRuleSet, GovernanceAction,
    GovernanceDraft, GovernanceDraftError, GovernanceEvent, GovernanceEventError,
    GovernanceEventKind, PreparedGovernanceChange, MAX_GOVERNANCE_CHANGE_PREIMAGE_BYTES,
};
pub use governance_admission::{
    GovernanceAdmissionMaterial, GovernanceAdmissionMaterialError, SignedGovernanceAdmission,
};
pub use governance_batch::{
    governance_batch_digest, GovernanceBatch, GovernanceBatchError, MAX_GOVERNANCE_BATCH,
};
pub use governance_fence::{
    fence_plan_admission_message, fence_recovery_claims_digest, FenceAckMaterial, FenceAckPhase,
    FenceMember, FenceMemberTransitionKind, FenceMemberTransitionMaterial, FenceMembership,
    FencePlan, FenceProtocolError, FenceRecoveryMaterial, FenceRecoveryPhase,
    FenceRecoverySetMaterial, FenceScope, FenceScopes, SignedFenceAck, SignedFenceMemberTransition,
    SignedFencePlanAdmission, SignedFenceRecovery, SignedFenceRecoverySet,
};
pub use governance_material::{
    verify_governance_change_confirmation, verify_governance_change_material,
    GovernanceChangeMaterialError,
};
pub use id::{AuthorizationId, CandidateIdentity, ParseAuthorizationIdError};
pub use publication::{
    PublicationBootstrapAnchor, PublicationBootstrapError, PublicationBoundary, PublicationScope,
    PublicationScopeKind,
};
pub use read_audit::{SensitiveReadAuditInput, SensitiveReadAuditIntent};
pub use registry::{
    valid_resource_action_identifiers, RegistrationState, RegistryEntry, RegistryLookup,
    RegistrySnapshot, RegistrySnapshotError,
};
pub use rule::{
    canonical_rule_set_version_bytes, rule_set_version_digest, IntegrityCheckedRuleSetVersion,
    OwnerScope, Rule, RuleEffect, RuleSetContent, RuleSetContentError, TenantScope, ValidityWindow,
    MAX_RULE_ID_BYTES,
};
pub use session_fence::{
    session_fence_plan_signature_message, SessionFenceAckMaterial, SessionFenceAckPhase,
    SessionFenceAdmissionMaterial, SessionFenceError, SessionFenceKind, SessionFenceMaterial,
    SessionFenceScope, SessionFenceScopeKind, SignedSessionFenceAck, SignedSessionFenceAdmission,
    SignedSessionFencePlan, MAX_CREDENTIAL_FENCE_FAMILIES,
};
pub use witness::{
    RollbackCheckpoint, RollbackTransition, RollbackWitnessError, SignedRollbackTransition,
};
