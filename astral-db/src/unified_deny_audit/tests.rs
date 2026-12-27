use super::*;

fn id(value: u8) -> AuthorizationId {
    AuthorizationId::from_bytes([value; 16])
}

fn input() -> DenyAuditInput {
    DenyAuditInput {
        audit_id: id(1),
        actor: CandidateIdentity {
            user_id: id(2),
            identity_card_id: id(3),
            user_card_id: id(4),
            tenant_id: id(5),
        },
        session_id: id(6),
        resource: "invoice".into(),
        action: "read".into(),
        reason: UnifiedDenyReason::MatchingDeny,
        target_digest: [7; 32],
        dependencies_digest: [8; 32],
        decided_at: 100,
    }
}

#[test]
fn audit_digest_binds_identity_request_decision_and_dependencies() {
    let original = input();
    let expected = DenyAuditIntent::prepare(original.clone()).unwrap();
    assert_eq!(
        DenyAuditIntent::prepare(original.clone()).unwrap().digest,
        expected.digest
    );
    let mut changed = Vec::new();
    let mut item = original.clone();
    item.actor.user_card_id = id(9);
    changed.push(item);
    let mut item = original.clone();
    item.session_id = id(9);
    changed.push(item);
    let mut item = original.clone();
    item.action = "write".into();
    changed.push(item);
    let mut item = original.clone();
    item.reason = UnifiedDenyReason::ScopeDenied;
    changed.push(item);
    let mut item = original.clone();
    item.reason = UnifiedDenyReason::NoMatchingAllow;
    changed.push(item);
    let mut item = original.clone();
    item.target_digest[0] ^= 1;
    changed.push(item);
    let mut item = original.clone();
    item.dependencies_digest[0] ^= 1;
    changed.push(item);
    let mut item = original;
    item.decided_at += 1;
    changed.push(item);
    for item in changed {
        assert_ne!(
            DenyAuditIntent::prepare(item).unwrap().digest,
            expected.digest
        );
    }
}

#[test]
fn audit_rejects_ambiguous_identity_and_noncanonical_resource() {
    let mut invalid = input();
    invalid.actor.tenant_id = id(0);
    assert!(matches!(
        DenyAuditIntent::prepare(invalid),
        Err(DenyAuditError::InvalidInput)
    ));
    let mut invalid = input();
    invalid.resource = "Invoice".into();
    assert!(matches!(
        DenyAuditIntent::prepare(invalid),
        Err(DenyAuditError::InvalidInput)
    ));
    let mut invalid = input();
    invalid.action = "read*".into();
    assert!(matches!(
        DenyAuditIntent::prepare(invalid),
        Err(DenyAuditError::InvalidInput)
    ));
    let mut invalid = input();
    invalid.decided_at = 0;
    assert!(matches!(
        DenyAuditIntent::prepare(invalid),
        Err(DenyAuditError::InvalidInput)
    ));
}
