use argon2::{password_hash::SaltString, Algorithm, Argon2, Params, PasswordHasher, Version};
use uuid::Uuid;

use super::*;

fn id() -> AuthorizationId {
    AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes())
}

fn verifier() -> String {
    let password = Uuid::new_v4().to_string();
    let salt = SaltString::encode_b64(Uuid::new_v4().as_bytes()).unwrap();
    Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(16384, 1, 4, Some(32)).unwrap(),
    )
    .hash_password(password.as_bytes(), &salt)
    .unwrap()
    .to_string()
}

fn spec() -> UnifiedInitialSpec {
    UnifiedInitialSpec {
        operation_id: id(), admin_user_id: id(), admin_identity_card_id: id(), admin_user_card_id: id(),
        tenant_id: id(), confirmer_user_id: id(), confirmer_identity_card_id: id(), credential_id: id(),
        login_name: format!("test-{}", Uuid::new_v4().simple()), password_hash: verifier(),
        rule_set_id: id(), binding_id: id(), binding_confirmation_id: id(), change_confirmation_id: id(),
        rule_version: "v1".into(),
        rule_content: r#"{"rules":[{"ruleId":"self","resource":"user_profile","action":"read","effect":"ALLOW"}]}"#.into(),
        binding_owner_scope: OwnerScope::AllUsers, binding_tenant_scope: TenantScope::SelfTenant,
        confirmed_at: 100, evidence_reference: "isolated-review".into(),
        resources: vec![
            UnifiedInitialResource { resource: "user_profile".into(), actions: vec!["read".into()] },
            UnifiedInitialResource { resource: "binding".into(), actions: vec!["create".into(), "confirm".into(), "remove".into(), "revoke-confirmation".into(),"create-overlay-only".into()] },
            UnifiedInitialResource { resource: "rule_set".into(), actions: vec!["version-publish".into(), "retire".into(),"confirm-change".into(), "create".into(), "read".into()] },
            UnifiedInitialResource { resource: "user_card".into(), actions: vec!["create".into(), "read".into(),"enable".into(),"disable".into()] },
        ],
    }
}

fn authority() -> UnifiedDatabaseAuthority {
    UnifiedDatabaseAuthority::new(id(), "isolated_test".into()).unwrap()
}

#[test]
fn plan_binds_every_sensitive_fact_and_emits_no_verifier() {
    let authority = authority();
    let source = spec();
    let original = UnifiedInitialPlan::prepare(authority.clone(), source.clone()).unwrap();
    let preview = serde_json::to_string(&original.preview()).unwrap();
    assert!(!preview.contains(&source.password_hash));
    assert!(!preview.contains("schemaSha256"));
    assert!(preview.contains(&source.login_name));
    let manifest = serde_json::to_value(original.manifest()).unwrap();
    assert_eq!(manifest["anchors"].as_array().unwrap().len(), 2);
    assert_eq!(manifest["registry_generation"], 1);
    assert_eq!(
        manifest["anchors"][0]["approval_digest"],
        hex::encode(original.digest())
    );

    let mut reordered = source.clone();
    reordered.resources.reverse();
    for entry in &mut reordered.resources {
        entry.actions.reverse();
    }
    let same = UnifiedInitialPlan::prepare(authority.clone(), reordered).unwrap();
    assert_eq!(original.digest(), same.digest());

    let mut changed = source.clone();
    changed.password_hash = verifier();
    assert_ne!(
        original.digest(),
        UnifiedInitialPlan::prepare(authority.clone(), changed)
            .unwrap()
            .digest()
    );
    let mut changed = source.clone();
    changed.confirmer_user_id = id();
    assert_ne!(
        original.digest(),
        UnifiedInitialPlan::prepare(authority.clone(), changed)
            .unwrap()
            .digest()
    );
    let mut changed = source.clone();
    changed.rule_content = r#"{"rules":[]}"#.into();
    assert_ne!(
        original.digest(),
        UnifiedInitialPlan::prepare(authority.clone(), changed)
            .unwrap()
            .digest()
    );
    assert_ne!(
        original.digest(),
        UnifiedInitialPlan::prepare(
            UnifiedDatabaseAuthority::new(id(), "isolated_test".into()).unwrap(),
            source
        )
        .unwrap()
        .digest()
    );
}

#[test]
fn invalid_identity_confirmation_registry_and_verifier_are_rejected() {
    let authority = authority();
    let source = spec();
    let mut changed = source.clone();
    changed.confirmer_user_id = changed.admin_user_id;
    assert!(UnifiedInitialPlan::prepare(authority.clone(), changed).is_err());
    let mut changed = source.clone();
    changed.credential_id = AuthorizationId::from_bytes([0; 16]);
    assert!(UnifiedInitialPlan::prepare(authority.clone(), changed).is_err());
    let mut changed = source.clone();
    changed.password_hash = "unsupported".into();
    assert!(UnifiedInitialPlan::prepare(authority.clone(), changed).is_err());
    let mut changed = source.clone();
    changed.resources[0].actions.clear();
    assert!(UnifiedInitialPlan::prepare(authority.clone(), changed).is_err());
    let mut changed = source.clone();
    changed
        .resources
        .iter_mut()
        .find(|entry| entry.resource == "user_card")
        .unwrap()
        .actions
        .retain(|action| action != "read");
    assert!(UnifiedInitialPlan::prepare(authority.clone(), changed).is_err());
    let mut changed = source.clone();
    changed.resources.push(changed.resources[0].clone());
    assert!(UnifiedInitialPlan::prepare(authority.clone(), changed).is_err());
    let mut changed = source.clone();
    changed.rule_content = r#"{"rules":[{"ruleId":"bad","resource":"unregistered","action":"read","effect":"ALLOW"}]}"#.into();
    assert!(UnifiedInitialPlan::prepare(authority.clone(), changed).is_err());
    let mut changed = source;
    changed.confirmed_at = 0;
    assert!(UnifiedInitialPlan::prepare(authority, changed).is_err());
}
