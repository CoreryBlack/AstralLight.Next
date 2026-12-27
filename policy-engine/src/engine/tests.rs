//! The legacy input type is a refusal boundary, even for a complete identity.
use super::PolicyEngine;
use astral_types::PolicyContext;
// No repository trait or authority implementation exists for this type.
struct UnreachableRepository;
#[tokio::test]
async fn integer_context_cannot_authorize_or_consult_a_repository() {
    let engine = PolicyEngine::new();
    let ctx = PolicyContext::builder()
        .user_id(Some(1))
        .identity_card_id(Some(2))
        .card_id(Some(3))
        .domain_id(Some(4))
        .tenant_id(Some(5))
        .principal_kind(Some("PLATFORM_USER".to_owned()))
        .resource(Some("identity_users".into()))
        .action("create".into())
        .build();
    for decision in [
        engine.evaluate(&ctx, &UnreachableRepository).await,
        engine.simulate(&ctx, &UnreachableRepository).await,
    ] {
        assert!(!decision.allowed);
        assert_eq!(decision.reason, "AUTHORIZATION_PENDING");
        assert!(decision.audit_required);
        assert!(decision.org_provenance.is_none());
        assert!(decision.snapshot_version.is_none());
        assert!(decision.matched_rule_id.is_none());
    }
}
