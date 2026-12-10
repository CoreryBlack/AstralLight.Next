//! Exact path parsing; the identifier alone does not prove access or ownership.

use astral_types::unified_authorization::AuthorizationId;

pub fn parse_unified_user_card_detail_path(path_and_query: &str) -> Option<AuthorizationId> {
    let id = path_and_query
        .strip_prefix("/main/api/v1/user-cards/")?
        .parse::<AuthorizationId>()
        .ok()?;
    (id.as_bytes() != &[0; 16]).then_some(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn card_detail_accepts_only_exact_nonzero_canonical_uuid() {
        let id = "00112233-4455-6677-8899-aabbccddeeff";
        assert_eq!(
            parse_unified_user_card_detail_path(&format!("/main/api/v1/user-cards/{id}"))
                .unwrap()
                .to_string(),
            id
        );
        for path in [
            "/main/api/v1/user-cards/00112233-4455-6677-8899-AABBCCDDEEFF",
            "/main/api/v1/user-cards/00112233-4455-6677-8899-aabbccddeeff?x=1",
            "/main/api/v1/user-cards/00112233-4455-6677-8899-aabbccddeeff/bindings",
            "/main/api/v1/user-cards/00000000-0000-0000-0000-000000000000",
            "/main/api/v1/user-cards/%30%30",
        ] {
            assert_eq!(parse_unified_user_card_detail_path(path), None);
        }
    }
}
