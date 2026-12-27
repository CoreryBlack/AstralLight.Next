use super::validate_unified_route_resources;
use astral_types::unified_authorization::{RegistrationState, RegistryEntry, RegistrySnapshot};
use std::num::NonZeroU64;

fn declarations() -> Vec<RegistryEntry> {
    [
        ("user_profile", vec!["read"]),
        ("user_card", vec!["create", "read", "enable", "disable"]),
        (
            "rule_set",
            vec![
                "create",
                "read",
                "version-publish",
                "confirm-change",
                "retire",
            ],
        ),
        (
            "binding",
            vec![
                "create",
                "confirm",
                "remove",
                "create-overlay-only",
                "revoke-confirmation",
            ],
        ),
    ]
    .into_iter()
    .map(|(resource, actions)| RegistryEntry {
        resource: resource.into(),
        actions: actions.into_iter().map(str::to_owned).collect(),
        state: RegistrationState::Active,
    })
    .collect()
}

#[test]
fn fixed_routes_require_every_registered_action_to_be_active() {
    let valid = declarations();
    let snapshot = RegistrySnapshot::new(NonZeroU64::MIN, valid.clone()).unwrap();
    assert!(validate_unified_route_resources(&snapshot).is_ok());
    let mut missing = valid.clone();
    missing
        .iter_mut()
        .find(|row| row.resource == "binding")
        .unwrap()
        .actions
        .retain(|action| action != "confirm");
    let snapshot = RegistrySnapshot::new(NonZeroU64::MIN, missing).unwrap();
    assert!(validate_unified_route_resources(&snapshot).is_err());
    let mut inactive = valid;
    inactive
        .iter_mut()
        .find(|row| row.resource == "user_card")
        .unwrap()
        .state = RegistrationState::Retired;
    let snapshot = RegistrySnapshot::new(NonZeroU64::MIN, inactive).unwrap();
    assert!(validate_unified_route_resources(&snapshot).is_err());
}
