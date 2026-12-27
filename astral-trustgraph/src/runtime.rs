//! Distributed TrustGraph: only verified unified routes can be mounted.
use axum::Router;
use std::sync::Arc;
#[path = "unified_runtime.rs"]
mod unified_runtime;
pub use unified_runtime::{run_hosted, HostedSdk};

fn unified_routes(
    authority: Arc<crate::service::unified_bootstrap_authority::UnifiedBootstrapSelfAuthority>,
    registry: &astral_types::unified_authorization::RegistrySnapshot,
) -> anyhow::Result<Router> {
    validate_unified_route_resources(registry)?;
    Ok(authority
        .clone()
        .governance_router()
        .merge(authority.clone().card_issuance_router())
        .merge(authority.rule_set_creation_router()))
}

fn validate_unified_route_resources(
    registry: &astral_types::unified_authorization::RegistrySnapshot,
) -> anyhow::Result<()> {
    use astral_types::unified_authorization::RegistryLookup;
    let reg = astral_types::ResourceRegistry::global();
    let validate = |resource: &str, action: &str| -> anyhow::Result<()> {
        reg.validate(resource, action)?;
        anyhow::ensure!(
            registry.lookup(resource, action) == RegistryLookup::Active,
            "unified route resource or action is not active: {resource}/{action}"
        );
        Ok(())
    };
    validate(
        astral_common::unified_gateway::UNIFIED_SELF_CONTEXT_RESOURCE,
        "read",
    )?;
    validate("user_card", "create")?;
    validate("user_card", "read")?;
    validate("rule_set", "create")?;
    validate("rule_set", "read")?;
    use policy_engine::unified_governance::GovernancePermission;
    for permission in GovernancePermission::ALL {
        validate(permission.resource(), permission.action())?;
    }
    Ok(())
}

#[cfg(test)]
mod unified_route_registry_tests;
