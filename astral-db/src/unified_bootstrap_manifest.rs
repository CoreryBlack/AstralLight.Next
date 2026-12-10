//! Strict parsing of deployment-supplied initial authorization pins.
//!
//! The parsed manifest is configuration, not an approval or authorization.
//! Each consuming service must independently pin its trusted source, verify
//! the selected writer, and verify all later governance signatures.

use std::{collections::BTreeSet, num::NonZeroU64};

use astral_types::unified_authorization::{
    AuthorizationId, PublicationBootstrapAnchor, PublicationScope, PublicationScopeKind,
};
use serde::Deserialize;

use crate::{unified_policy_snapshot::unified_policy_scope_key, UnifiedDatabaseAuthority};

const MAX_MANIFEST_BYTES: usize = 2 * 1024 * 1024;
const MAX_ANCHORS: usize = 4096;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    database_server_id: AuthorizationId,
    database_name: String,
    registry_generation: NonZeroU64,
    registry_hash: String,
    anchors: Vec<Anchor>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Anchor {
    kind: AnchorKind,
    tenant_id: AuthorizationId,
    aggregate_id: AuthorizationId,
    bootstrap_id: AuthorizationId,
    artifact_hash: String,
    approval_digest: String,
    evidence_reference: String,
    created_at: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum AnchorKind {
    CardBindings,
    SharedRuleSet,
}

pub struct UnifiedBootstrapManifest {
    pub database: UnifiedDatabaseAuthority,
    pub registry_generation: NonZeroU64,
    pub registry_hash: [u8; 32],
    pub anchors: Vec<PublicationBootstrapAnchor>,
}

#[derive(Debug, thiserror::Error)]
#[error("invalid unified bootstrap manifest")]
pub struct UnifiedBootstrapManifestError;

fn digest(value: &str) -> Result<[u8; 32], UnifiedBootstrapManifestError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(UnifiedBootstrapManifestError);
    }
    hex::decode(value)
        .map_err(|_| UnifiedBootstrapManifestError)?
        .try_into()
        .map_err(|_| UnifiedBootstrapManifestError)
}

pub fn parse_unified_bootstrap_manifest(
    bytes: &[u8],
) -> Result<UnifiedBootstrapManifest, UnifiedBootstrapManifestError> {
    if bytes.is_empty() || bytes.len() > MAX_MANIFEST_BYTES {
        return Err(UnifiedBootstrapManifestError);
    }
    let manifest: Manifest =
        serde_json::from_slice(bytes).map_err(|_| UnifiedBootstrapManifestError)?;
    let registry_hash = digest(&manifest.registry_hash)?;
    if manifest.anchors.is_empty()
        || manifest.anchors.len() > MAX_ANCHORS
        || manifest.registry_generation.get() == u64::MAX
        || registry_hash == [0; 32]
    {
        return Err(UnifiedBootstrapManifestError);
    }
    let database =
        UnifiedDatabaseAuthority::new(manifest.database_server_id, manifest.database_name)
            .map_err(|_| UnifiedBootstrapManifestError)?;
    let mut scopes = BTreeSet::new();
    let mut anchors = Vec::with_capacity(manifest.anchors.len());
    for anchor in manifest.anchors {
        let scope = PublicationScope {
            tenant_id: anchor.tenant_id,
            aggregate_id: anchor.aggregate_id,
            kind: match anchor.kind {
                AnchorKind::CardBindings => PublicationScopeKind::CardBindings,
                AnchorKind::SharedRuleSet => PublicationScopeKind::SharedRuleSet,
            },
        };
        if !scopes.insert(unified_policy_scope_key(scope)) {
            return Err(UnifiedBootstrapManifestError);
        }
        anchors.push(
            PublicationBootstrapAnchor::prepare(
                scope,
                anchor.bootstrap_id,
                digest(&anchor.artifact_hash)?,
                digest(&anchor.approval_digest)?,
                anchor.evidence_reference.into_bytes(),
                anchor.created_at,
            )
            .map_err(|_| UnifiedBootstrapManifestError)?,
        );
    }
    Ok(UnifiedBootstrapManifest {
        database,
        registry_generation: manifest.registry_generation,
        registry_hash,
        anchors,
    })
}
