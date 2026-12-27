//! Strict deployment pins for one session fence node.
//!
//! Membership is owner-approved before startup and never inferred from mutable
//! database rows. Installing the local fence makes the node deny-only;
//! a separate recovery owner must still make it READY before serving.
use std::{num::NonZeroU64, str::FromStr, sync::Arc};

use astral_db::unified_governance_fence::{GovernanceFenceVerifier, SessionFenceVerifier};
use astral_types::unified_authorization::{AuthorizationId, FenceMember, FenceMembership};
use policy_engine::unified_request_fence::LocalRequestFence;

const MAX_MANIFEST_BYTES: u64 = 64 * 1024;

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct NodeManifest {
    cluster_id: String,
    membership_generation: u64,
    members: Vec<FenceMember>,
    node_id: String,
    incarnation_id: String,
    node_generation: u64,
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
    match std::env::var(name).as_deref() {
        Ok("true") => Ok(true),
        Ok("false") | Err(std::env::VarError::NotPresent) => Ok(false),
        _ => Err(anyhow::anyhow!("{name} must be true or false")),
    }
}

/// Immutable components shared by startup and the fenced runtime worker.
pub struct SessionFenceNodePins {
    pub membership: FenceMembership,
    pub node: AuthorizationId,
    pub incarnation: AuthorizationId,
    pub generation: NonZeroU64,
    pub signing_seed: [u8; 32],
    pub governance_key: [u8; 32],
    pub fence: Arc<LocalRequestFence>,
}

#[derive(Clone)]
pub struct SessionFenceNodeComponents {
    pub authority: Arc<super::UnifiedBootstrapSelfAuthority>,
    pub pins: Option<Arc<SessionFenceNodePins>>,
}

impl SessionFenceNodePins {
    pub(crate) async fn open_control(
        &self,
        transport: astral_generation::Transport<'_>,
        boot: uuid::Uuid,
    ) -> anyhow::Result<Arc<astral_generation::Cluster>> {
        use astral_generation::{Cluster, Roster};
        let path = std::path::PathBuf::from(
            std::env::var_os("ASTRAL_GENERATION_STATE_DIR")
                .ok_or_else(|| anyhow::anyhow!("generation state directory is required"))?,
        );
        anyhow::ensure!(
            path.is_absolute() && path.is_dir(),
            "a private, absolute generation directory is required"
        );
        let local = self
            .membership
            .members()
            .iter()
            .position(|member| member.node_id() == self.node)
            .ok_or_else(|| anyhow::anyhow!("node is not pinned"))? as u64
            + 1;
        let roster = Roster::from_membership(&self.membership);
        let file = path.join(format!("{}.redb", self.node));
        let genesis = strict_bool("ASTRAL_GENERATION_GENESIS")?;
        let cluster = Cluster::connect(
            roster,
            astral_generation::Instance {
                node: local,
                boot: astral_generation::Id::from_bytes(*boot.as_bytes()),
            },
            ed25519_dalek::SigningKey::from_bytes(&self.signing_seed),
            &file,
            genesis,
            transport,
        )
        .await?;
        Ok(cluster)
    }
}

fn enabled() -> anyhow::Result<bool> {
    strict_bool("ASTRAL_UNIFIED_SESSION_FENCE_NODE_ENABLED")
}

pub(super) fn pins(database_fingerprint: [u8; 32]) -> anyhow::Result<Option<SessionFenceNodePins>> {
    if !enabled()? {
        return Ok(None);
    }
    let path = std::env::var_os("ASTRAL_UNIFIED_SESSION_FENCE_NODE_MANIFEST")
        .ok_or_else(|| anyhow::anyhow!("session fence node manifest unavailable"))?;
    let bytes = std::fs::read(path)
        .map_err(|_| anyhow::anyhow!("session fence node manifest unavailable"))?;
    anyhow::ensure!(
        bytes.len() as u64 <= MAX_MANIFEST_BYTES,
        "session fence node manifest too large"
    );
    let manifest: NodeManifest = serde_json::from_slice(&bytes)
        .map_err(|error| anyhow::anyhow!("invalid session fence node manifest: {error}"))?;
    anyhow::ensure!(
        !manifest.members.is_empty() && manifest.members.len() <= 256,
        "session fence membership size is invalid"
    );
    anyhow::ensure!(
        manifest.membership_generation > 0 && manifest.membership_generation != u64::MAX,
        "session fence membership generation is invalid"
    );
    anyhow::ensure!(
        manifest.node_generation > 0 && manifest.node_generation != u64::MAX,
        "session fence node generation is invalid"
    );
    let cluster = identity(&manifest.cluster_id, "session fence cluster id")?;
    let membership_generation = NonZeroU64::new(manifest.membership_generation)
        .ok_or_else(|| anyhow::anyhow!("session fence membership generation is invalid"))?;
    let members = manifest.members;
    let membership = FenceMembership::prepare(
        cluster,
        database_fingerprint,
        membership_generation,
        members,
    )
    .map_err(|_| anyhow::anyhow!("session fence membership is invalid"))?;
    let node = identity(&manifest.node_id, "session fence node id")?;
    let incarnation = identity(&manifest.incarnation_id, "session fence incarnation")?;
    let generation = NonZeroU64::new(manifest.node_generation)
        .ok_or_else(|| anyhow::anyhow!("session fence node generation is invalid"))?;
    let signing_seed = hex_32(
        &std::env::var("ASTRAL_UNIFIED_SESSION_FENCE_NODE_SIGNING_SEED")
            .map_err(|_| anyhow::anyhow!("session fence node signing seed unavailable"))?,
        "session fence node signing seed",
    )?;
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
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&signing_seed);
    anyhow::ensure!(
        membership.member(node).is_some_and(
            |member| member.verification_key() == &signing_key.verifying_key().to_bytes()
        ),
        "session fence node key is not pinned membership"
    );
    SessionFenceVerifier::new(database_fingerprint, membership.clone(), identity_key)
        .map_err(|_| anyhow::anyhow!("session fence verifier is invalid"))?;
    let fence = Arc::new(LocalRequestFence::new_generation_bound(1024, 256)?);
    Ok(Some(SessionFenceNodePins {
        membership,
        node,
        incarnation,
        generation,
        signing_seed,
        governance_key,
        fence,
    }))
}

/// Attach the local fence to the authority, preserving the exact
/// Arcs for node construction. This must happen before the authority is shared.
pub(super) fn attach(
    authority: super::UnifiedBootstrapSelfAuthority,
    database_fingerprint: [u8; 32],
    pins: Option<SessionFenceNodePins>,
) -> anyhow::Result<SessionFenceNodeComponents> {
    let Some(pins) = pins else {
        return Ok(SessionFenceNodeComponents {
            authority: Arc::new(authority),
            pins: None,
        });
    };
    let governance = Arc::new(
        GovernanceFenceVerifier::new(database_fingerprint, pins.membership.clone())
            .map_err(|_| anyhow::anyhow!("session fence governance verifier is invalid"))?,
    );
    let authority = authority
        .with_local_request_fence(Arc::clone(&pins.fence))
        .with_governance_fence_verifier(governance)
        .map_err(|_| anyhow::anyhow!("session fence governance pin mismatch"))?;
    Ok(SessionFenceNodeComponents {
        authority: Arc::new(authority),
        pins: Some(Arc::new(pins)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_flag_is_strict_and_default_off() {
        assert_eq!(strict_bool("TEST_ONLY_FLAG").ok(), Some(false));
    }
}
