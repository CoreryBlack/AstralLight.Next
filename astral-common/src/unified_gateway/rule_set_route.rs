//! Exact canonical path parsing, without URL normalization or query fallback.

use astral_types::unified_authorization::AuthorizationId;

const PREFIX: &str = "/main/api/v1/rule-sets/";
const COLLECTION: &str = "/main/api/v1/rule-sets";

/// The full URI is signed. Only a canonical view and one optional candidate
/// are valid. No duplicate, abbreviated or decoded parameters are accepted.
pub fn parse_rule_set_review(path: &str) -> Option<(AuthorizationId, Option<AuthorizationId>)> {
    let (prefix, query) = path.split_once("?view=conflict")?;
    let id = parse_unified_rule_set_detail_path(prefix)?;
    let choice = if query.is_empty() {
        None
    } else {
        let operation = query
            .strip_prefix("&candidate=")?
            .parse::<AuthorizationId>()
            .ok()?;
        if operation.as_bytes() == &[0; 16] {
            return None;
        }
        Some(operation)
    };
    Some((id, choice))
}

/// This parses an identity candidate only, not target ownership or access.
pub fn parse_unified_rule_set_detail_path(path_and_query: &str) -> Option<AuthorizationId> {
    let id = path_and_query
        .strip_prefix(PREFIX)?
        .parse::<AuthorizationId>()
        .ok()?;
    (id.as_bytes() != &[0; 16]).then_some(id)
}

/// Parse a canonical collection request and optional exclusive UUID cursor.
/// The outer option rejects malformed paths; neither form grants access.
pub fn parse_unified_rule_set_collection_path(
    path_and_query: &str,
) -> Option<Option<AuthorizationId>> {
    if path_and_query == COLLECTION {
        return Some(None);
    }
    let id = path_and_query
        .strip_prefix("/main/api/v1/rule-sets?after=")?
        .parse::<AuthorizationId>()
        .ok()?;
    (id.as_bytes() != &[0; 16]).then_some(Some(id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unified_rule_set_detail_requires_exact_path_and_nonzero_canonical_uuid() {
        let path = "/main/api/v1/rule-sets/00112233-4455-6677-8899-aabbccddeeff";
        assert_eq!(
            parse_unified_rule_set_detail_path(path)
                .unwrap()
                .to_string(),
            "00112233-4455-6677-8899-aabbccddeeff"
        );
        for invalid in [
            "/main/api/v1/rule-sets/00112233-4455-6677-8899-AABBCCDDEEFF",
            "/main/api/v1/rule-sets/00112233-4455-6677-8899-aabbccddeeff?x=1",
            "/main/api/v1/rule-sets/00112233-4455-6677-8899-aabbccddeeff/entries",
            "/main/api/v1/rule-sets/00000000-0000-0000-0000-000000000000",
            "/main/api/v1/rule-sets/%30%30",
        ] {
            assert_eq!(parse_unified_rule_set_detail_path(invalid), None);
        }
    }

    #[test]
    fn unified_rule_set_collection_accepts_only_one_canonical_cursor() {
        assert_eq!(
            parse_unified_rule_set_collection_path("/main/api/v1/rule-sets"),
            Some(None)
        );
        let path = "/main/api/v1/rule-sets?after=00112233-4455-6677-8899-aabbccddeeff";
        assert_eq!(
            parse_unified_rule_set_collection_path(path)
                .unwrap()
                .unwrap()
                .to_string(),
            "00112233-4455-6677-8899-aabbccddeeff"
        );
        for invalid in [
            "/main/api/v1/rule-sets?after=00112233-4455-6677-8899-AABBCCDDEEFF",
            "/main/api/v1/rule-sets?after=00000000-0000-0000-0000-000000000000",
            "/main/api/v1/rule-sets?after=00112233-4455-6677-8899-aabbccddeeff&x=1",
            "/main/api/v1/rule-sets?after=%30%30",
            "/main/api/v1/rule-sets?after=",
            "/main/api/v1/rule-sets?x=1",
            "/main/api/v1/rule-sets/",
        ] {
            assert_eq!(parse_unified_rule_set_collection_path(invalid), None);
        }
    }
}
