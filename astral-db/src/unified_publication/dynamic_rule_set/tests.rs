use super::*;
use astral_types::unified_authorization::{IntegrityCheckedRuleSetVersion, RuleSetContent};
use ed25519_dalek::{Signer, SigningKey};

fn id(value: u8) -> AuthorizationId {
    AuthorizationId::from_bytes([value; 16])
}

fn fixture() -> (
    UnifiedDatabaseAuthority,
    SigningKey,
    DynamicRuleSetBootstrapMaterial,
) {
    let authority = UnifiedDatabaseAuthority::new(id(1), "isolated_test".into()).unwrap();
    let signer = SigningKey::from_bytes(&[3; 32]);
    let material = DynamicRuleSetBootstrapMaterial {initial:InitialRuleSet{version:"v1".into(),confirmation_id:id(14),affected_scope:"tenant".into(),content:r#"{"rules":[{"ruleId":"read","resource":"invoice","action":"read","effect":"ALLOW"}]}"#.into()},
        database_fingerprint: authority.fingerprint(),
        operation_id: id(2),
        tenant_id: id(4),
        rule_set_id: id(5),
        actor: CandidateIdentity {
            user_id: id(7),
            identity_card_id: id(8),
            user_card_id: id(9),
            tenant_id: id(4),
        },
        actor_session_id: id(10),
        scope_id: id(11),
        request_digest: [12; 32],
        decisions_digest: [13; 32],
        issued_at: 100,
        valid_until: 130,
    };
    (authority, signer, material)
}

#[test]
fn signed_genesis_binds_rules_and_confirmation() {
    let (authority, signer, material) = fixture();
    let source = material.initial_source();
    let version = source.current_version.as_ref().unwrap();
    let checked = IntegrityCheckedRuleSetVersion::verify(
        &version.version,
        &version.content,
        &version.timestamp,
        &version.hash_input,
        &version.hash,
    )
    .unwrap();
    assert_eq!(checked.rules().rules().len(), 1);
    assert!(!RuleSetContent::parse(&version.content)
        .unwrap()
        .rules()
        .is_empty());
    assert_eq!(source.change_confirmations.len(), 1);
    assert_eq!(
        source.change_confirmations[0].confirmation_id,
        material.initial.confirmation_id
    );
    assert_eq!(source.generation, Some(NonZeroU64::MIN));
    assert_eq!(
        material.initial_artifact_hash(),
        shared_rule_set_hash(material.rule_set_id, &source)
    );

    let signature = signer
        .sign(&material.signature_message().unwrap())
        .to_bytes();
    let anchor = material.anchor(signature).unwrap();
    assert_eq!(anchor.evidence_reference().len(), EVIDENCE_LEN);
    assert_eq!(
        verify_dynamic_rule_set_bootstrap(
            &material.initial,
            &anchor,
            &authority,
            signer.verifying_key().to_bytes()
        ),
        Ok(material)
    );
}

#[test]
fn signature_rejects_changed_writer_actor_request_or_genesis() {
    let (authority, signer, original) = fixture();
    let signature = signer
        .sign(&original.signature_message().unwrap())
        .to_bytes();
    let anchor = original.anchor(signature).unwrap();
    let mut variants = Vec::new();
    let mut changed = original.clone();
    changed.initial.version = "different".into();
    variants.push(changed);
    let mut changed = original.clone();
    changed.initial.content = r#"{"rules":[]}"#.into();
    variants.push(changed);
    let mut changed = original.clone();
    changed.initial.affected_scope = "different".into();
    variants.push(changed);
    let mut changed = original.clone();
    changed.initial.confirmation_id = id(40);
    variants.push(changed);
    let mut changed = original.clone();
    changed.operation_id = id(20);
    variants.push(changed);
    let mut changed = original.clone();
    changed.rule_set_id = id(20);
    variants.push(changed);
    let mut changed = original.clone();
    changed.actor.user_id = id(20);
    variants.push(changed);
    let mut changed = original.clone();
    changed.actor.identity_card_id = id(20);
    variants.push(changed);
    let mut changed = original.clone();
    changed.actor.user_card_id = id(20);
    variants.push(changed);
    let mut changed = original.clone();
    changed.actor_session_id = id(20);
    variants.push(changed);
    let mut changed = original.clone();
    changed.scope_id = id(20);
    variants.push(changed);
    let mut changed = original.clone();
    changed.request_digest[0] ^= 1;
    variants.push(changed);
    let mut changed = original.clone();
    changed.decisions_digest[0] ^= 1;
    variants.push(changed);
    let mut changed = original.clone();
    changed.issued_at += 1;
    variants.push(changed);
    let mut changed = original.clone();
    changed.valid_until += 1;
    variants.push(changed);
    for changed in variants {
        let changed_anchor = changed.anchor(signature).unwrap();
        assert_ne!(
            verify_dynamic_rule_set_bootstrap(
                &changed.initial,
                &changed_anchor,
                &authority,
                signer.verifying_key().to_bytes(),
            ),
            Ok(changed),
        );
    }
    let other_writer = UnifiedDatabaseAuthority::new(id(21), "isolated_test".into()).unwrap();
    assert_ne!(
        verify_dynamic_rule_set_bootstrap(
            &original.initial,
            &anchor,
            &other_writer,
            signer.verifying_key().to_bytes()
        ),
        Ok(original.clone()),
    );
    let other_key = SigningKey::from_bytes(&[4; 32]);
    assert_ne!(
        verify_dynamic_rule_set_bootstrap(
            &original.initial,
            &anchor,
            &authority,
            other_key.verifying_key().to_bytes()
        ),
        Ok(original.clone()),
    );
    let nonempty = PublicationBootstrapAnchor::prepare(
        anchor.scope(),
        anchor.bootstrap_id(),
        [99; 32],
        *anchor.approval_digest(),
        anchor.evidence_reference().to_vec(),
        anchor.created_at(),
    )
    .unwrap();
    assert_eq!(
        verify_dynamic_rule_set_bootstrap(
            &original.initial,
            &nonempty,
            &authority,
            signer.verifying_key().to_bytes()
        ),
        Err(DynamicRuleSetBootstrapError::Conflict),
    );
}

#[test]
fn rejects_cross_tenant_wrong_scope_and_invalid_time() {
    let (authority, signer, mut material) = fixture();
    material.actor.tenant_id = id(22);
    assert_eq!(
        material.signature_message(),
        Err(DynamicRuleSetBootstrapError::Invalid)
    );
    material.actor.tenant_id = material.tenant_id;
    material.valid_until = material.issued_at + 121;
    assert_eq!(
        material.signature_message(),
        Err(DynamicRuleSetBootstrapError::Invalid)
    );
    material.valid_until = material.issued_at + 30;
    let signature = signer
        .sign(&material.signature_message().unwrap())
        .to_bytes();
    let anchor = material.anchor(signature).unwrap();
    let wrong_scope = PublicationBootstrapAnchor::prepare(
        PublicationScope {
            kind: PublicationScopeKind::CardBindings,
            ..anchor.scope()
        },
        anchor.bootstrap_id(),
        material.initial_artifact_hash(),
        *anchor.approval_digest(),
        anchor.evidence_reference().to_vec(),
        anchor.created_at(),
    )
    .unwrap();
    assert_eq!(
        verify_dynamic_rule_set_bootstrap(
            &material.initial,
            &wrong_scope,
            &authority,
            signer.verifying_key().to_bytes()
        ),
        Err(DynamicRuleSetBootstrapError::Invalid),
    );
}
