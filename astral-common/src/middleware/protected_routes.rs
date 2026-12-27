//! HTTP operation metadata only. Does not assert identity, ownership or authorization.
use astral_types::{AstralError, ResourceRegistry};
use axum::routing::MethodFilter;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Read,
    Create,
    Update,
    PostUpdate,
    Delete,
    Test,
    Approve,
}

impl Operation {
    pub fn method(self) -> &'static str {
        match self {
            Self::Read => "GET",
            Self::Create | Self::PostUpdate | Self::Test | Self::Approve => "POST",
            Self::Update => "PUT",
            Self::Delete => "DELETE",
        }
    }

    pub fn filter(self) -> MethodFilter {
        match self {
            Self::Read => MethodFilter::GET,
            Self::Create | Self::PostUpdate | Self::Test | Self::Approve => MethodFilter::POST,
            Self::Update => MethodFilter::PUT,
            Self::Delete => MethodFilter::DELETE,
        }
    }

    pub fn action(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Create => "create",
            Self::Update | Self::PostUpdate => "update",
            Self::Delete => "delete",
            Self::Test => "test",
            Self::Approve => "approve",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Route {
    pub path: &'static str,
    pub resource: &'static str,
    pub operation: Operation,
}

pub(super) fn matches_path(template: &str, path: &str) -> bool {
    let mut segments = path.split('/');
    for part in template.split('/') {
        let Some(value) = segments.next() else {
            return false;
        };
        let valid = match part {
            "{id}" | "{uid}" | "{tenant_id}" | "{request_id}" => {
                !value.starts_with('0')
                    && value.bytes().all(|b| b.is_ascii_digit())
                    && value.parse::<i64>().is_ok()
            }
            "{membership_id}" | "{grant_id}" | "{mask_id}" => {
                !value.is_empty()
                    && !matches!(value, "." | "..")
                    && !value.contains(['%', '?', '#', '\\'])
            }
            _ => part == value,
        };
        if !valid {
            return false;
        }
    }
    segments.next().is_none()
}

pub(super) fn resolve(
    routes: &'static [Route],
    path: &str,
    method: &str,
) -> Option<&'static Route> {
    let method = if method == "HEAD" { "GET" } else { method };
    routes
        .iter()
        .find(|route| route.operation.method() == method && matches_path(route.path, path))
}

pub fn validate(routes: &[Route]) -> Result<(), AstralError> {
    let mut registered = std::collections::BTreeSet::new();
    for route in routes {
        let shape = route
            .path
            .split('/')
            .map(|segment| {
                if segment.starts_with('{') {
                    "{}"
                } else {
                    segment
                }
            })
            .collect::<Vec<_>>();
        if namespace(route.path).is_none()
            || route.path.contains("//")
            || route.path.ends_with('/')
            || !registered.insert((route.operation.method(), shape))
        {
            return Err(AstralError::Validation(format!(
                "Invalid or duplicate route {} {}",
                route.operation.method(),
                route.path
            )));
        }
        ResourceRegistry::global()
            .validate(route.resource, route.operation.action())
            .map_err(|error| {
                AstralError::Validation(format!(
                    "{} {}: {error}",
                    route.operation.method(),
                    route.path
                ))
            })?;
    }
    Ok(())
}

const fn route(resource: &'static str, path: &'static str, operation: Operation) -> Route {
    Route {
        resource,
        path,
        operation,
    }
}
use Operation::{Approve, Create, Delete, PostUpdate, Read, Update};

pub const MFA: &[Route] = &[
    route("identity_users", "/mfa/status", Read),
    route("identity_users", "/mfa/verify", Create),
    route("identity_users", "/mfa/enable", Create),
    route("identity_users", "/mfa/disable", Create),
    route("identity_users", "/mfa/recovery-codes", Create),
];

pub const GOVERNANCE: &[Route] = &[
    route("admin_group", "/admin-groups", Read),
    route("admin_group", "/admin-groups", Create),
    route("admin_group", "/admin-groups/{id}", Read),
    route("admin_group", "/admin-groups/{id}", Update),
    route("admin_group", "/admin-groups/{id}", Delete),
    route("admin_group", "/admin-groups/{id}/members", Read),
    route("admin_group", "/admin-groups/{id}/members", Create),
    route("admin_group", "/admin-groups/{id}/members/{uid}", Delete),
    route("permission_rule", "/delegations", Read),
    route("permission_rule", "/delegations/by-delegator", Read),
    route("permission_rule", "/delegations/by-delegate", Read),
    route("permission_rule", "/delegations", Create),
    route("permission_rule", "/delegations/{id}", Update),
    route("permission_rule", "/delegations/{id}/revoke", PostUpdate),
    route("permission_request", "/permission-requests", Create),
    route("permission_request", "/permission-requests", Read),
    route("permission_request", "/permission-requests/mine", Read),
    route("permission_request", "/permission-requests/{id}", Read),
    route(
        "permission_request",
        "/permission-requests/{id}/cancel",
        PostUpdate,
    ),
    route(
        "permission_request",
        "/permission-requests/{id}/approve",
        Approve,
    ),
    route(
        "permission_request",
        "/permission-requests/{id}/reject",
        Approve,
    ),
    route("permission_request", "/permission-requests/pending", Read),
    route(
        "org_authority_edge",
        "/org-authority-edges/roots/{tenant_id}",
        Read,
    ),
    route("org_authority_edge", "/org-authority-edges/attach", Create),
    route(
        "org_authority_edge",
        "/org-authority-edges/move",
        PostUpdate,
    ),
    route(
        "org_authority_edge",
        "/org-authority-edges/detach",
        PostUpdate,
    ),
    route("org_unit_card", "/org-unit-cards/{tenant_id}", Read),
    route(
        "org_unit_card",
        "/org-unit-cards/{tenant_id}/grants/{grant_id}/revoke",
        PostUpdate,
    ),
    route("org_unit_card", "/org-unit-cards/{tenant_id}/masks", Create),
    route(
        "org_unit_card",
        "/org-unit-cards/{tenant_id}/masks/{mask_id}/revoke",
        PostUpdate,
    ),
    route("org_membership", "/org-memberships", Create),
    route(
        "org_membership",
        "/org-memberships/{membership_id}/revoke",
        PostUpdate,
    ),
    route(
        "permission_request",
        "/permission-requests/org-scopes",
        Create,
    ),
    route(
        "permission_request",
        "/permission-requests/org-scopes/{request_id}",
        Read,
    ),
    route(
        "permission_request",
        "/permission-requests/org-scopes/{request_id}/approve",
        Approve,
    ),
    route(
        "permission_request",
        "/permission-requests/org-scopes/{request_id}/reject",
        Approve,
    ),
    route(
        "permission_request",
        "/permission-requests/org-scopes/{request_id}/cancel",
        PostUpdate,
    ),
];

pub fn mfa(path: &str, method: &str) -> Option<&'static Route> {
    resolve(MFA, path, method)
}

pub fn governance(path: &str, method: &str) -> Option<&'static Route> {
    resolve(GOVERNANCE, path, method)
}

fn namespace(path: &str) -> Option<&str> {
    path.strip_prefix('/')?
        .split('/')
        .next()
        .filter(|segment| !segment.is_empty())
}

pub fn is_governance_path(path: &str) -> bool {
    namespace(path).is_some_and(|name| {
        GOVERNANCE
            .iter()
            .any(|route| namespace(route.path) == Some(name))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_ambiguous_registration_even_if_parameter_names_differ() {
        assert!(validate(&[
            route("permission_request", "/permission-requests/{id}", Read),
            route(
                "permission_request",
                "/permission-requests/{request_id}",
                Read
            )
        ])
        .is_err());
        validate(GOVERNANCE).unwrap();
        for contract in GOVERNANCE {
            assert!(is_governance_path(contract.path));
            let actual = contract
                .path
                .replace("{tenant_id}", "1")
                .replace("{request_id}", "2")
                .replace("{id}", "3")
                .replace("{uid}", "4")
                .replace("{grant_id}", "g-a")
                .replace("{membership_id}", "m-a")
                .replace("{mask_id}", "k-a");
            assert_eq!(
                governance(&actual, contract.operation.method()),
                Some(contract)
            );
            assert!(governance(
                &format!("{actual}/extra/extra"),
                contract.operation.method()
            )
            .is_none());
        }
        assert!(!is_governance_path("/permission-requests-extra"));
    }

    #[test]
    fn governance_actions_require_a_complete_route_and_the_correct_resource() {
        use crate::middleware::permission_check_shared::resolve_permission_action;
        for (path, action) in [
            ("/permission-requests/7/approve", "approve"),
            ("/permission-requests/org-scopes/17/reject", "approve"),
            ("/permission-requests/7/cancel", "update"),
            ("/delegations/7/revoke", "update"),
            ("/org-unit-cards/7/masks/abc-123/revoke", "update"),
            ("/org-authority-edges/detach", "update"),
            ("/org-memberships/m-8/revoke", "update"),
        ] {
            assert!(is_governance_path(path));
            let route = governance(path, "POST").unwrap();
            assert_eq!(route.operation.action(), action);
            assert_eq!(
                resolve_permission_action("identity_users", path, "POST"),
                None
            );
            assert_eq!(
                resolve_permission_action(route.resource, path, "DELETE"),
                None
            );
        }
        for path in [
            "/permission-requests/other/approve",
            "/permission-requests/1/2/reject",
            "/org-unit-cards/1/masks//revoke",
            "/org-memberships/../revoke",
            "/delegations/0/revoke",
            "/delegations/%31/revoke",
        ] {
            assert!(governance(path, "POST").is_none(), "{path}");
        }
    }
}
