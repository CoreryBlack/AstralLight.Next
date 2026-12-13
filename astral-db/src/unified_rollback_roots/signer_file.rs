//! The admin tool and distributed governance writer use the same private
//! file format. Neither the path nor key material is included in errors.
use super::{SigningKey, WitnessError};

pub fn load_rollback_signer_from_env() -> Result<SigningKey, WitnessError> {
    let path =
        std::env::var("ASTRAL_UNIFIED_ROLLBACK_SIGNER_FILE").map_err(|_| WitnessError::Conflict)?;
    load_rollback_signer(&path)
}

#[cfg(not(unix))]
pub fn load_rollback_signer(_: &str) -> Result<SigningKey, WitnessError> {
    Err(WitnessError::Conflict)
}

#[cfg(unix)]
pub fn load_rollback_signer(path: &str) -> Result<SigningKey, WitnessError> {
    use std::{io::Read, os::unix::fs::PermissionsExt};
    let private = |metadata: &std::fs::Metadata| {
        metadata.is_file() && metadata.permissions().mode() & 0o077 == 0
    };
    if !std::fs::symlink_metadata(path).is_ok_and(|m| private(&m)) {
        return Err(WitnessError::Conflict);
    }
    let file = std::fs::File::open(path).map_err(|_| WitnessError::Conflict)?;
    if !file.metadata().is_ok_and(|m| private(&m)) {
        return Err(WitnessError::Conflict);
    }
    let mut bytes = Vec::with_capacity(129);
    let mut seed = [0u8; 32];
    let result = (|| {
        file.take(129)
            .read_to_end(&mut bytes)
            .map_err(|_| WitnessError::Conflict)?;
        if bytes.len() > 128 {
            return Err(WitnessError::Conflict);
        }
        let text = std::str::from_utf8(&bytes).map_err(|_| WitnessError::Conflict)?;
        hex::decode_to_slice(text.trim(), &mut seed).map_err(|_| WitnessError::Conflict)?;
        if seed == [0; 32] {
            return Err(WitnessError::Conflict);
        }
        Ok(SigningKey::from_bytes(&seed))
    })();
    bytes.fill(0);
    seed.fill(0);
    result
}
