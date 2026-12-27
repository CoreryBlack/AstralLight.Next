//! Exact Monitor HTTP contracts shared by the edge, handler and ownership resolver.
//! Matching identifies an operation only. All routes require policy evidence
//! and the host's SoD recheck. Platform views also require active administration.
use super::protected_routes::{self, Operation, Route};
use astral_types::AstralError;
pub const PREFIX: &str = "/api/v1/monitor";

/// The platform owns collection and metric views. Business objects are
/// scoped to the verified card tenant, including dashboard aggregates.
pub fn tenant_owned(route: &Route) -> bool {
    // New routes require platform administration unless explicitly scoped.
    matches!(
        route.path,
        "/alerts"
            | "/alerts/{id}"
            | "/alerts/{id}/toggle"
            | "/alert-history"
            | "/alert-history/{id}/ack"
            | "/activity-logs"
            | "/notifications"
            | "/notifications/{id}"
            | "/notifications/{id}/test"
            | "/alerts-summary"
            | "/activities"
            | "/dashboard"
    )
}

const fn monitor(path: &'static str, operation: Operation) -> Route {
    Route {
        path,
        resource: "monitor",
        operation,
    }
}

const fn notification(path: &'static str, operation: Operation) -> Route {
    Route {
        path,
        resource: "notification",
        operation,
    }
}

use Operation::{Create, Delete, PostUpdate, Read, Test, Update};
pub const ROUTES: &[Route] = &[
    monitor("/alerts", Read),
    monitor("/alerts", Create),
    monitor("/alerts/{id}", Read),
    monitor("/alerts/{id}", Update),
    monitor("/alerts/{id}", Delete),
    monitor("/alerts/{id}/toggle", PostUpdate),
    monitor("/alert-history", Read),
    monitor("/alert-history/{id}/ack", Update),
    monitor("/activity-logs", Read),
    notification("/notifications", Read),
    notification("/notifications", Create),
    notification("/notifications/{id}", Update),
    notification("/notifications/{id}/test", Test),
    monitor("/latency", Read),
    monitor("/resources", Read),
    monitor("/trend", Read),
    monitor("/services", Read),
    monitor("/alerts-summary", Read),
    monitor("/activities", Read),
    monitor("/metrics/history", Read),
    monitor("/metrics", Read),
    monitor("/system-info", Read),
    monitor("/dashboard", Read),
];

pub fn resolve(path: &str, method: &str) -> Option<&'static Route> {
    protected_routes::resolve(ROUTES, path, method)
}

pub const MAX_BODY: usize = 64 * 1024;
pub const MAX_RESPONSE: usize = 4 * 1024 * 1024;

/// Both ends bind the exact path and operation. No implicit HEAD mutation or
/// query-selected tenant/target. All object IDs are local to the signed tenant.
pub fn operation(path: &str, method: &str) -> Option<&'static Route> {
    let route = resolve(path.strip_prefix(PREFIX)?, method)?;
    (route.operation.method() == method).then_some(route)
}

pub fn policy_resource(route: &Route) -> &'static str {
    if tenant_owned(route) {
        route.resource
    } else {
        "platform_monitor"
    }
}

pub fn validate() -> Result<(), AstralError> {
    astral_types::ResourceRegistry::global()
        .validate("platform_monitor", "read")
        .map_err(|e| AstralError::Validation(e.to_string()))?;
    protected_routes::validate(ROUTES)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_method_has_one_registered_operation() {
        validate().unwrap();
        assert_eq!(
            ROUTES.iter().filter(|route| tenant_owned(route)).count(),
            16
        );
        assert!(!tenant_owned(&monitor("/unknown", Read)));
        for route in ROUTES {
            let path = route.path.replace("{id}", "7");
            assert_eq!(resolve(&path, route.operation.method()), Some(route));
            let matches = ROUTES
                .iter()
                .filter(|other| {
                    other.operation.method() == route.operation.method()
                        && protected_routes::matches_path(other.path, &path)
                })
                .count();
            assert_eq!(matches, 1, "{route:?}");
            if route.operation == Read {
                assert_eq!(resolve(&path, "HEAD"), Some(route));
            }
        }
    }

    #[test]
    fn no_prefix_or_method_fallback() {
        for id in [
            "",
            "0",
            "-1",
            "+2",
            "01",
            "%31",
            "2/3",
            "9223372036854775808",
        ] {
            assert!(resolve(&format!("/notifications/{id}/test"), "POST").is_none());
        }
        for (path, method) in [
            ("/alerts/rules", "DELETE"),
            ("/alerts/7/toggle", "PUT"),
            ("/alert-rules/7/toggle", "POST"),
            ("/metrics/history/other", "GET"),
            ("/notifications/7/test", "HEAD"),
            ("/channels", "POST"),
            ("/alerts", "PATCH"),
            ("/stats", "GET"),
        ] {
            assert!(resolve(path, method).is_none(), "{method} {path}");
        }
    }
}
