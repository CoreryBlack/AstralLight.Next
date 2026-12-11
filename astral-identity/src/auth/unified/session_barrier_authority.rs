//! Strict deployment pins for the independent session-barrier authority.
//!
//! Membership is loaded from an owner-controlled manifest, never discovered
//! from mutable database state. These pins authorize verification only; they
//! do not prove that every process able to write sessions uses this fence.
use std::{num::NonZeroU64, str::FromStr, sync::Arc};

use astral_db::{
    unified_governance_admission::UnifiedGovernanceAdmissionVerifier,
    unified_governance_fence::{GovernanceFenceVerifier, SessionFenceVerifier},
};
use astral_types::unified_authorization::{AuthorizationId, FenceMember, FenceMembership};

use super::login::{SessionBarrierRelayAuthorities, UnifiedSessionFenceSigner};

const MAX_MANIFEST_BYTES: u64 = 64 * 1024;

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct MembershipManifest {
    cluster_id: String,
    membership_generation: u64,
    members: Vec<MembershipMemberManifest>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct MembershipMemberManifest {
    node_id: String,
    verification_key: String,
}

fn hex_32(value: &str, what: &'static str) -> anyhow::Result<[u8; 32]> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    {
        return Err(anyhow::anyhow!(
            "invalid {what}; use 64 lowercase hex bytes"
        ));
    }
    hex::decode(value)
        .map_err(|_| anyhow::anyhow!("invalid {what}; use 64 lowercase hex bytes"))?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid {what}; use 64 lowercase hex bytes"))
}

fn identity(value: &str, what: &'static str) -> anyhow::Result<AuthorizationId> {
    AuthorizationId::from_str(value).map_err(|_| anyhow::anyhow!("invalid {what}"))
}

fn strict_bool(name: &str) -> anyhow::Result<bool> {
    match std::env::var(name) {
        Ok(value) if value == "true" => Ok(true),
        Ok(value) if value == "false" => Ok(false),
        Ok(_) => Err(anyhow::anyhow!("{name} must be true or false")),
        Err(std::env::VarError::NotPresent) => Ok(false),
        Err(_) => Err(anyhow::anyhow!("{name} must be true or false")),
    }
}

#[derive(Clone)]
pub struct SessionBarrierAuthorityPins {
    pub relay_enabled: bool,
    pub authorities: Option<Arc<SessionBarrierRelayAuthorities>>,
    pub signer: Option<Arc<UnifiedSessionFenceSigner>>,
}

impl SessionBarrierAuthorityPins {
    /// HTTP serving requires the complete pinned authority set; absent or
    /// partial test pins stay deny-only and never fall back to source commits.
    pub fn serving_authority(&self) -> Option<&Self> {
        match (self.authorities.as_ref(), self.signer.as_ref()) {
            (Some(_), Some(_)) if self.relay_enabled => Some(self),
            _ => None,
        }
    }
}

/// Read an owner-approved membership file and independently pinned keys.
/// Missing relay enablement returns disabled; any malformed enabled setup
/// fails startup. This function performs no database read or network I/O.
pub fn from_env(
    authority: &astral_db::UnifiedDatabaseAuthority,
) -> anyhow::Result<SessionBarrierAuthorityPins> {
    let database_fingerprint = authority.fingerprint();
    let relay_enabled = strict_bool("ASTRAL_UNIFIED_SESSION_BARRIER_RELAY_ENABLED")?;
    if !relay_enabled {
        return Ok(SessionBarrierAuthorityPins {
            relay_enabled: false,
            authorities: None,
            signer: None,
        });
    }
    let path = std::env::var_os("ASTRAL_UNIFIED_SESSION_BARRIER_MANIFEST")
        .ok_or_else(|| anyhow::anyhow!("session barrier manifest unavailable"))?;
    let bytes = std::fs::read(&path)
        .map_err(|_| anyhow::anyhow!("session barrier manifest unavailable"))?;
    anyhow::ensure!(
        bytes.len() as u64 <= MAX_MANIFEST_BYTES,
        "session barrier manifest too large"
    );
    let manifest: MembershipManifest = serde_json::from_slice(&bytes)
        .map_err(|error| anyhow::anyhow!("invalid session barrier manifest: {error}"))?;
    anyhow::ensure!(
        !manifest.members.is_empty() && manifest.members.len() <= 256,
        "session barrier membership size is invalid"
    );
    anyhow::ensure!(
        manifest.membership_generation > 0 && manifest.membership_generation != u64::MAX,
        "session barrier membership generation is invalid"
    );
    let cluster_id = identity(&manifest.cluster_id, "session barrier cluster id")?;
    let generation = NonZeroU64::new(manifest.membership_generation)
        .ok_or_else(|| anyhow::anyhow!("session barrier membership generation is invalid"))?;
    let mut members = Vec::with_capacity(manifest.members.len());
    for member in &manifest.members {
        let node_id = identity(&member.node_id, "session barrier node id")?;
        let verification_key = hex_32(
            &member.verification_key,
            "session barrier node verification key",
        )?;
        members.push(
            FenceMember::new(node_id, verification_key)
                .map_err(|_| anyhow::anyhow!("session barrier member is invalid"))?,
        );
    }
    let membership =
        FenceMembership::prepare(cluster_id, database_fingerprint, generation, members)
            .map_err(|_| anyhow::anyhow!("session barrier membership is invalid"))?;
    let signing_seed = hex_32(
        &std::env::var("ASTRAL_UNIFIED_SESSION_FENCE_SIGNING_SEED")
            .map_err(|_| anyhow::anyhow!("session fence signing seed unavailable"))?,
        "session fence signing seed",
    )?;
    let signer = UnifiedSessionFenceSigner::new(signing_seed)
        .map_err(|_| anyhow::anyhow!("session fence signing seed is invalid"))?;
    let governance_key = hex_32(
        &std::env::var("ASTRAL_UNIFIED_GOVERNANCE_PUBLIC_KEY")
            .map_err(|_| anyhow::anyhow!("unified governance public key unavailable"))?,
        "unified governance public key",
    )?;
    let identity_key = hex_32(
        &std::env::var("ASTRAL_UNIFIED_SESSION_FENCE_IDENTITY_PUBLIC_KEY")
            .map_err(|_| anyhow::anyhow!("session fence identity public key unavailable"))?,
        "session fence identity public key",
    )?;
    let governance_fence =
        GovernanceFenceVerifier::new(database_fingerprint, membership.clone())
            .map_err(|_| anyhow::anyhow!("session barrier governance verifier is invalid"))?;
    let session_fence =
        SessionFenceVerifier::new(database_fingerprint, membership.clone(), identity_key)
            .map_err(|_| anyhow::anyhow!("session fence verifier is invalid"))?;
    Ok(SessionBarrierAuthorityPins {
        relay_enabled: true,
        signer: Some(Arc::new(signer)),
        authorities: Some(Arc::new(SessionBarrierRelayAuthorities {
            membership,
            governance_fence: Arc::new(governance_fence),
            governance_admission: Arc::new(
                UnifiedGovernanceAdmissionVerifier::new(authority.clone(), governance_key)
                    .map_err(|_| anyhow::anyhow!("unified governance verifier is invalid"))?,
            ),
            session_fence: Arc::new(session_fence),
        })),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_keys_are_exact_lowercase_bytes() {
        assert_eq!(hex_32(&"ab".repeat(32), "key").unwrap(), [0xab; 32]);
        assert!(hex_32(&"AB".repeat(32), "key").is_err());
        assert!(hex_32(&"ab".repeat(31), "key").is_err());
    }
}
