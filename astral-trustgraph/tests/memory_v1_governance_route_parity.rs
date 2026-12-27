//! memory—v1: Governance router and registration parity without external services.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use astral_common::config::AppConfig;
use astral_trustgraph::{
    api::{
        governance_routes::governance_routes, memory_v1_permission::MEMORY_V1_ROUTE_REGISTRATIONS,
    },
    build_memory_v1_offline_app_state,
};
use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
    Router,
};
use policy_engine::PolicyEngine;

use tower::ServiceExt;

// memory—v1: Parse only the production Router expression, rejecting unrecognized
// syntax so a future route construction style cannot silently evade the guard.
fn router_routes() -> BTreeSet<(String, String)> {
    let source = include_str!("../src/api/governance_routes.rs");
    let body = source
        .split_once("pub fn governance_routes() -> Router<MemoryV1State> {")
        .expect("governance router signature changed")
        .1
        .split_once("\n}")
        .expect("governance router end missing")
        .0;
    let mut tokens = Vec::new();
    let mut chars = body.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch.is_whitespace() {
            continue;
        }
        if ch == '"' {
            let mut value = String::new();
            loop {
                let next = chars.next().expect("unterminated route string");
                if next == '"' {
                    break;
                }
                assert_ne!(next, '\\', "escaped route literals require parser review");
                value.push(next);
            }
            tokens.push(format!("\"{value}\""));
        } else if ch.is_ascii_alphanumeric() || ch == '_' {
            let mut ident = String::from(ch);
            while chars
                .peek()
                .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_')
            {
                ident.push(chars.next().unwrap());
            }
            tokens.push(ident);
        } else {
            assert!(".:(),".contains(ch), "unrecognized Router syntax: {ch}");
            tokens.push(ch.to_string());
        }
    }
    let mut pos = 0;
    fn take<'a>(tokens: &'a [String], pos: &mut usize) -> &'a str {
        let value = tokens.get(*pos).expect("incomplete Router expression");
        *pos += 1;
        value
    }
    fn expect(tokens: &[String], pos: &mut usize, expected: &str) {
        assert_eq!(
            take(tokens, pos),
            expected,
            "Router expression requires review"
        );
    }
    for token in ["Router", ":", ":", "new", "(", ")"] {
        expect(&tokens, &mut pos, token);
    }
    let mut routes = BTreeSet::new();
    while pos < tokens.len() {
        for token in [".", "route", "("] {
            expect(&tokens, &mut pos, token);
        }
        let literal = take(&tokens, &mut pos);
        let path = literal
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .expect("literal route path required");
        assert!(
            path.starts_with("/governance/") && !path.contains(['{', '}', '*']),
            "route path requires review: {path}"
        );
        expect(&tokens, &mut pos, ",");
        loop {
            let method = take(&tokens, &mut pos);
            assert!(
                ["get", "post", "put", "patch", "delete", "options", "head", "trace"]
                    .contains(&method),
                "unsupported method: {method}"
            );
            expect(&tokens, &mut pos, "(");
            let handler = take(&tokens, &mut pos);
            assert!(
                handler
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_'),
                "handler syntax requires review"
            );
            expect(&tokens, &mut pos, ")");
            assert!(
                routes.insert((method.to_ascii_uppercase(), path.to_owned())),
                "duplicate route"
            );
            if tokens.get(pos).is_some_and(|t| t == ".") {
                pos += 1;
            } else {
                break;
            }
        }
        if tokens.get(pos).is_some_and(|t| t == ",") {
            pos += 1;
        }
        expect(&tokens, &mut pos, ")");
    }
    assert!(!routes.is_empty(), "no governance routes found");
    routes
}

#[tokio::test]
async fn governance_router_and_registration_match_in_both_directions() {
    let actual = router_routes();
    let mut registered = BTreeSet::new();
    for route in MEMORY_V1_ROUTE_REGISTRATIONS
        .iter()
        .filter(|r| r.path.starts_with("/governance/"))
    {
        assert!(
            registered.insert((route.method.to_owned(), route.path.to_owned())),
            "duplicate governance registration: {} {}",
            route.method,
            route.path
        );
    }
    assert_eq!(
        actual, registered,
        "Router and memory-v1 registrations differ"
    );

    let paths: BTreeSet<_> = actual
        .iter()
        .chain(&registered)
        .map(|(_, path)| path.as_str())
        .collect();
    let app: Router = governance_routes().with_state(build_memory_v1_offline_app_state(
        AppConfig::default(),
        Arc::new(PolicyEngine::new()),
    ));
    for path in paths {
        for method in [
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
            Method::HEAD,
            Method::TRACE,
            Method::CONNECT,
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method.clone())
                        .uri(path)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            if actual.contains(&(method.as_str().to_owned(), path.to_owned())) {
                assert_eq!(
                    response.status(),
                    StatusCode::SERVICE_UNAVAILABLE,
                    "registered handler must reject missing admission: {method} {path}"
                );
            } else {
                assert_eq!(
                    response.status(),
                    StatusCode::METHOD_NOT_ALLOWED,
                    "unexpected Router method: {method} {path}"
                );
            }
        }
    }
}

#[test]
fn governance_registration_has_exact_primary_and_compound_actions() {
    // Binding create always confirms; create-overlay-only applies only to the
    // overlay-only branch. Both rule-set changes require confirm-change.
    let expected = BTreeMap::from([
        (
            ("POST", "/governance/bindings"),
            ("binding", "create", &["confirm", "create-overlay-only"][..]),
        ),
        (
            ("DELETE", "/governance/bindings"),
            ("binding", "remove", &[][..]),
        ),
        (
            ("POST", "/governance/bindings/confirm"),
            ("binding", "confirm", &[][..]),
        ),
        (
            ("POST", "/governance/bindings/confirm/batch"),
            ("binding", "confirm", &[][..]),
        ),
        (
            ("POST", "/governance/bindings/revoke-confirmation"),
            ("binding", "revoke-confirmation", &[][..]),
        ),
        (
            ("POST", "/governance/rule-sets"),
            ("rule_set", "create", &["confirm-change"][..]),
        ),
        (
            ("POST", "/governance/rule-sets/publish"),
            ("rule_set", "version-publish", &["confirm-change"][..]),
        ),
        (
            ("POST", "/governance/rule-sets/retire"),
            ("rule_set", "retire", &[][..]),
        ),
        (
            ("POST", "/governance/user-cards"),
            ("user_card", "create", &[][..]),
        ),
        (
            ("POST", "/governance/user-cards/enable"),
            ("user_card", "enable", &[][..]),
        ),
        (
            ("POST", "/governance/user-cards/disable"),
            ("user_card", "disable", &[][..]),
        ),
    ]);
    let mut actual = BTreeMap::new();
    for route in MEMORY_V1_ROUTE_REGISTRATIONS
        .iter()
        .filter(|r| r.path.starts_with("/governance/"))
    {
        assert!(
            actual
                .insert(
                    (route.method, route.path),
                    (route.resource, route.action, route.additional_actions)
                )
                .is_none(),
            "duplicate governance registration"
        );
    }
    assert_eq!(actual, expected, "governance action metadata changed");
}
