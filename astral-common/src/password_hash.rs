//! Shared bounds for the unified Identity password verifier format.

/// Check syntax and resource bounds without verifying a password or granting
/// access. Identity still owns credential creation, rotation and verification.
pub fn bounded_argon2id_password_hash(value: &str) -> bool {
    let Ok(hash) = argon2::password_hash::PasswordHash::new(value) else {
        return false;
    };
    hash.algorithm.as_str() == "argon2id"
        && hash.version == Some(19)
        && hash.salt.is_some()
        && hash.hash.as_ref().is_some_and(|output| output.len() == 32)
        && hash.params.iter().count() == 3
        && hash
            .params
            .get_decimal("m")
            .is_some_and(|value| (16_384..=65_536).contains(&value))
        && hash
            .params
            .get_decimal("t")
            .is_some_and(|value| (1..=4).contains(&value))
        && hash
            .params
            .get_decimal("p")
            .is_some_and(|value| (1..=8).contains(&value))
}
