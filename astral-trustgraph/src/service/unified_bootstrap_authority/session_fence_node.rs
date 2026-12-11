//! Strict deployment pins for one session fence node.
//!
//! Membership is owner-approved before startup and never inferred from mutable
//! database rows. Installing the local fence/mirror makes the node deny-only;
//! a separate recovery owner must still make it READY before serving.
use std::{num::NonZeroU64, str::FromStr, sync::Arc};

use astral_db::{
    unified_content_mirror::ContentMirror,
    unified_governance_fence::{GovernanceFenceVerifier, SessionFenceVerifier},
    UnifiedDatabaseAuthority,
};
use astral_types::unified_authorization::{AuthorizationId, FenceMember, FenceMembership};
use policy_engine::unified_request_fence::LocalRequestFence;
use sqlx::{MySqlPool, Row};

const MAX_MANIFEST_BYTES: u64 = 64 * 1024;

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct NodeManifest {
    cluster_id: String,
    membership_generation: u64,
    members: Vec<MemberManifest>,
    node_id: String,
    incarnation_id: String,
    node_generation: u64,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct MemberManifest {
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
    pub session: SessionFenceVerifier,
    pub fence: Arc<LocalRequestFence>,
    pub mirror: Arc<ContentMirror>,
}

#[derive(Clone)]
pub struct SessionFenceNodeComponents {
    pub authority: Arc<super::UnifiedBootstrapSelfAuthority>,
    pub pins: Option<Arc<SessionFenceNodePins>>,
}

fn enabled() -> anyhow::Result<bool> {
    strict_bool("ASTRAL_UNIFIED_SESSION_FENCE_NODE_ENABLED")
}

/// Materialize the owner-approved pinned fence membership on a fresh unified
/// database. Existing rows must match every pinned byte; this is baseline
/// registration, not compatibility repair and never rewrites another cluster.
pub(super) async fn bootstrap_membership(
    pool: &MySqlPool,
    database: &UnifiedDatabaseAuthority,
    pins: &SessionFenceNodePins,
) -> anyhow::Result<()> {
    let membership = &pins.membership;
    let mut tx = pool
        .begin()
        .await
        .map_err(|_| anyhow::anyhow!("fence membership bootstrap is unavailable"))?;
    sqlx::query("INSERT INTO unified_auth_gf_cluster (cluster_id,database_fingerprint,membership_generation,membership_digest,member_count,barrier_count,revision) VALUES (?,?,?,?,0,1) ON DUPLICATE KEY UPDATE cluster_id=cluster_id")
        .bind(membership.cluster_id().as_bytes().as_slice())
        .bind(database.fingerprint().as_slice())
        .bind(membership.generation().get())
        .bind(membership.digest().as_slice())
        .bind(membership.members().len() as i64)
        .execute(&mut *tx)
        .await
        .map_err(|_| anyhow::anyhow!("fence membership bootstrap is unavailable"))?;
    let cluster = sqlx::query("SELECT database_fingerprint,membership_generation,membership_digest,member_count,barrier_count,revision FROM unified_auth_gf_cluster WHERE cluster_id=? FOR UPDATE")
        .bind(membership.cluster_id().as_bytes().as_slice())
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| anyhow::anyhow!("fence membership bootstrap is unavailable"))?;
    let fingerprint: [u8; 32] = cluster
        .try_get::<Vec<u8>, _>("database_fingerprint")?
        .try_into()
        .map_err(|_| anyhow::anyhow!("fence membership bootstrap mismatch"))?;
    if fingerprint != database.fingerprint()
        || cluster.try_get::<u64, _>("membership_generation")? != membership.generation().get()
        || cluster
            .try_get::<Vec<u8>, _>("membership_digest")?
            .as_slice()
            != membership.digest().as_slice()
        || cluster.try_get::<u64, _>("member_count")? != membership.members().len() as u64
        || cluster.try_get::<u64, _>("barrier_count")? != 0
        || cluster.try_get::<u64, _>("revision")? != 1
    {
        return Err(anyhow::anyhow!("fence membership bootstrap mismatch"));
    }
    for member in membership.members() {
        sqlx::query("INSERT INTO unified_auth_gf_member (cluster_id,node_id,verification_key,incarnation_id,node_generation,membership_generation,node_state,reconciled_digest) VALUES (?,?,?,NULL,0,?,'ISOLATED',NULL) ON DUPLICATE KEY UPDATE node_id=node_id")
            .bind(membership.cluster_id().as_bytes().as_slice())
            .bind(member.node_id().as_bytes().as_slice())
            .bind(member.verification_key().as_slice())
            .bind(membership.generation().get())
            .execute(&mut *tx)
            .await
            .map_err(|_| anyhow::anyhow!("fence membership bootstrap is unavailable"))?;
    }
    let rows = sqlx::query("SELECT node_id,verification_key,incarnation_id,node_generation,membership_generation,CAST(node_state AS CHAR) AS node_state,reconciled_digest FROM unified_auth_gf_member WHERE cluster_id=? ORDER BY node_id")
        .bind(membership.cluster_id().as_bytes().as_slice())
        .fetch_all(&mut *tx)
        .await
        .map_err(|_| anyhow::anyhow!("fence membership bootstrap is unavailable"))?;
    if rows.len() != membership.members().len() {
        return Err(anyhow::anyhow!("fence membership bootstrap mismatch"));
    }
    for (row, member) in rows.iter().zip(membership.members()) {
        let node: [u8; 16] = row
            .try_get::<Vec<u8>, _>("node_id")?
            .try_into()
            .map_err(|_| anyhow::anyhow!("fence membership bootstrap mismatch"))?;
        let key: [u8; 32] = row
            .try_get::<Vec<u8>, _>("verification_key")?
            .try_into()
            .map_err(|_| anyhow::anyhow!("fence membership bootstrap mismatch"))?;
        let incarnation: Option<Vec<u8>> = row.try_get("incarnation_id")?;
        let reconciled: Option<Vec<u8>> = row.try_get("reconciled_digest")?;
        if node != *member.node_id().as_bytes()
            || key != *member.verification_key()
            || incarnation.is_some()
            || row.try_get::<u64, _>("node_generation")? != 0
            || row.try_get::<u64, _>("membership_generation")? != membership.generation().get()
            || row.try_get::<String, _>("node_state")? != "ISOLATED"
            || reconciled.is_some()
        {
            return Err(anyhow::anyhow!("fence membership bootstrap mismatch"));
        }
    }
    sqlx::query("INSERT INTO unified_auth_sf_cluster_state (cluster_id,barrier_count,revision) VALUES (?,0,1) ON DUPLICATE KEY UPDATE cluster_id=cluster_id")
        .bind(membership.cluster_id().as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .map_err(|_| anyhow::anyhow!("fence membership bootstrap is unavailable"))?;
    let session = sqlx::query("SELECT barrier_count,revision FROM unified_auth_sf_cluster_state WHERE cluster_id=? FOR UPDATE")
        .bind(membership.cluster_id().as_bytes().as_slice())
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| anyhow::anyhow!("fence membership bootstrap is unavailable"))?;
    if session.try_get::<u64, _>("barrier_count")? != 0
        || session.try_get::<u64, _>("revision")? != 1
    {
        return Err(anyhow::anyhow!("fence membership bootstrap mismatch"));
    }
    tx.commit()
        .await
        .map_err(|_| anyhow::anyhow!("fence membership bootstrap is unavailable"))?;
    Ok(())
}

/// Load and prebuild fail-closed local components. The fence starts isolated
/// and the mirror starts empty; this function performs no database or MQ I/O.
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
    let mut members = Vec::with_capacity(manifest.members.len());
    for member in &manifest.members {
        let node = identity(&member.node_id, "session fence member node id")?;
        let key = hex_32(
            &member.verification_key,
            "session fence member verification key",
        )?;
        members.push(
            FenceMember::new(node, key)
                .map_err(|_| anyhow::anyhow!("session fence member is invalid"))?,
        );
    }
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
    let session = SessionFenceVerifier::new(database_fingerprint, membership.clone(), identity_key)
        .map_err(|_| anyhow::anyhow!("session fence verifier is invalid"))?;
    let fence = Arc::new(LocalRequestFence::new_with_required_service_lease(
        1024, 256,
    )?);
    let mirror = Arc::new(ContentMirror::new());
    Ok(Some(SessionFenceNodePins {
        membership,
        node,
        incarnation,
        generation,
        signing_seed,
        governance_key,
        session,
        fence,
        mirror,
    }))
}

/// Attach the local fence and mirror to the authority, preserving the exact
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
        .map_err(|_| anyhow::anyhow!("session fence governance pin mismatch"))?
        .with_candidate_content_mirror(Arc::clone(&pins.mirror))
        .map_err(|_| anyhow::anyhow!("session fence content components are invalid"))?;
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
