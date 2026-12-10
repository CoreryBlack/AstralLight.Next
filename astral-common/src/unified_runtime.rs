//! Shared startup selection for the distributed unified authorization runtime.
//!
//! This selects service wiring only. It does not prove route coverage,
//! topology, node membership, publication completion or production readiness.

use std::{ffi::OsStr, time::Duration};

const ENV: &str = "ASTRAL_UNIFIED_DISTRIBUTED_RUNTIME_ENABLED";
const AUTHORITY_TIMEOUT_ENV: &str = "ASTRAL_UNIFIED_AUTHORITY_TIMEOUT_MS";
const DEFAULT_AUTHORITY_TIMEOUT_MS: u64 = 15_000;
const MIN_AUTHORITY_TIMEOUT_MS: u64 = 1_000;
const MAX_AUTHORITY_TIMEOUT_MS: u64 = 25_000;

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
#[error("invalid unified distributed runtime selection")]
pub struct UnifiedRuntimeSelectionError;

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
#[error("invalid unified authority timeout")]
pub struct UnifiedAuthorityTimeoutError;

fn parse(value: Option<&OsStr>) -> Result<bool, UnifiedRuntimeSelectionError> {
    match value {
        None => Ok(false),
        Some(value) if value == OsStr::new("true") => Ok(true),
        Some(value) if value == OsStr::new("false") => Ok(false),
        Some(_) => Err(UnifiedRuntimeSelectionError),
    }
}

/// Read once during process startup; request paths must not consult the env.
pub fn unified_distributed_runtime_enabled() -> Result<bool, UnifiedRuntimeSelectionError> {
    parse(std::env::var_os(ENV).as_deref())
}

fn parse_authority_timeout(
    value: Option<&OsStr>,
) -> Result<Duration, UnifiedAuthorityTimeoutError> {
    let Some(value) = value else {
        return Ok(Duration::from_millis(DEFAULT_AUTHORITY_TIMEOUT_MS));
    };
    let value = value.to_str().ok_or(UnifiedAuthorityTimeoutError)?;
    if value.is_empty()
        || value.starts_with('0')
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(UnifiedAuthorityTimeoutError);
    }
    let millis: u64 = value.parse().map_err(|_| UnifiedAuthorityTimeoutError)?;
    if !(MIN_AUTHORITY_TIMEOUT_MS..=MAX_AUTHORITY_TIMEOUT_MS).contains(&millis) {
        return Err(UnifiedAuthorityTimeoutError);
    }
    Ok(Duration::from_millis(millis))
}

/// Read once at startup. This bounds each configured operation; it does not
/// relax evidence checks or make an uncertain commit safe to retry.
pub fn unified_authority_timeout() -> Result<Duration, UnifiedAuthorityTimeoutError> {
    parse_authority_timeout(std::env::var_os(AUTHORITY_TIMEOUT_ENV).as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_selection_is_explicit_and_strict() {
        assert_eq!(parse(None), Ok(false));
        assert_eq!(parse(Some(OsStr::new("false"))), Ok(false));
        assert_eq!(parse(Some(OsStr::new("true"))), Ok(true));
        for invalid in ["", "TRUE", " true", "1"] {
            assert!(parse(Some(OsStr::new(invalid))).is_err());
        }
    }

    #[test]
    fn authority_timeout_is_bounded_and_strict() {
        assert_eq!(
            parse_authority_timeout(None).unwrap(),
            Duration::from_secs(15)
        );
        for millis in ["1000", "15000", "25000"] {
            assert_eq!(
                parse_authority_timeout(Some(OsStr::new(millis))).unwrap(),
                Duration::from_millis(millis.parse().unwrap())
            );
        }
        for invalid in [
            "", "0", "999", "25001", "015000", " 15000", "1.5", "-1", "true",
        ] {
            assert!(parse_authority_timeout(Some(OsStr::new(invalid))).is_err());
        }
    }
}
