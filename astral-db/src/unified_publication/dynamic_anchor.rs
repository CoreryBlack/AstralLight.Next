//! Load a candidate genesis row; each scope must verify its own signature.

use astral_types::unified_authorization::{
    AuthorizationId, PublicationBootstrapAnchor, PublicationScope, PublicationScopeKind,
};
use sqlx::{MySql, Row, Transaction};

use super::PublicationReadError as Error;
use crate::UnifiedDatabaseAuthority;

fn fixed<const N: usize>(bytes: Vec<u8>) -> Result<[u8; N], Error> {
    bytes.try_into().map_err(|_| Error::Conflict)
}

/// This reads the exact scope on the configured writer, but a database row is
/// never a trusted anchor until the corresponding signature is verified.
pub(super) async fn read_dynamic_anchor_in_transaction(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    scope: PublicationScope,
) -> Result<PublicationBootstrapAnchor, Error> {
    if scope.tenant_id.as_bytes() == &[0; 16] || scope.aggregate_id.as_bytes() == &[0; 16] {
        return Err(Error::InvalidRequest);
    }
    let kind = match scope.kind {
        PublicationScopeKind::CardBindings => "CARD_BINDING_CHANGED",
        PublicationScopeKind::SharedRuleSet => "RULE_SET_VERSION_CHANGED",
    };
    authority
        .verify_in_tx(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    let row = sqlx::query(
        "SELECT LEFT(bootstrap_id,17) AS bootstrap_id, initial_source_generation, \
         LEFT(artifact_hash,33) AS artifact_hash, LEFT(approval_digest,33) AS approval_digest, \
         LEFT(evidence_reference,256) AS evidence_reference, created_at \
         FROM unified_auth_publication_bootstrap \
         WHERE tenant_id=? AND event_kind=? AND aggregate_id=?",
    )
    .bind(scope.tenant_id.as_bytes().as_slice())
    .bind(kind)
    .bind(scope.aggregate_id.as_bytes().as_slice())
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| Error::Unknown)?
    .ok_or(Error::Missing)?;
    let generation: u64 = row
        .try_get("initial_source_generation")
        .map_err(|_| Error::Unknown)?;
    if generation != 1 {
        return Err(Error::Conflict);
    }
    let id = AuthorizationId::from_bytes(fixed(
        row.try_get("bootstrap_id").map_err(|_| Error::Unknown)?,
    )?);
    let artifact = fixed(row.try_get("artifact_hash").map_err(|_| Error::Unknown)?)?;
    let approval = fixed(row.try_get("approval_digest").map_err(|_| Error::Unknown)?)?;
    let evidence: Vec<u8> = row
        .try_get("evidence_reference")
        .map_err(|_| Error::Unknown)?;
    let created_at: i64 = row.try_get("created_at").map_err(|_| Error::Unknown)?;
    let anchor =
        PublicationBootstrapAnchor::prepare(scope, id, artifact, approval, evidence, created_at)
            .map_err(|_| Error::Conflict)?;
    authority
        .verify_in_tx(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    Ok(anchor)
}
