//! Decode a represented publication head; this is not a signed-chain proof.
use std::num::NonZeroU64;

use super::super::ContentMirrorError as Error;
use super::{CandidateContentImage, ContentFamily as F, Reader};
use astral_types::unified_authorization::{
    PublicationBoundary, PublicationScope, PublicationScopeKind,
};

pub(in crate::unified_content_mirror) fn read_publication_head(
    image: &CandidateContentImage,
    scope: PublicationScope,
) -> Result<(PublicationBoundary, Vec<u8>), Error> {
    if scope.tenant_id.as_bytes() == &[0; 16] || scope.aggregate_id.as_bytes() == &[0; 16] {
        return Err(Error::Invalid);
    }
    let mut key = scope.tenant_id.as_bytes().to_vec();
    key.push(match scope.kind {
        PublicationScopeKind::CardBindings => 1,
        PublicationScopeKind::SharedRuleSet => 2,
    });
    key.extend_from_slice(scope.aggregate_id.as_bytes());
    let mut r = Reader::new(
        image.get(F::PublicationHeads, &key).ok_or(Error::Changed)?,
        F::PublicationHeads,
    )
    .map_err(|_| Error::Changed)?;
    let publication_revision =
        NonZeroU64::new(r.generation().map_err(|_| Error::Changed)?).ok_or(Error::Changed)?;
    let source_generation =
        NonZeroU64::new(r.generation().map_err(|_| Error::Changed)?).ok_or(Error::Changed)?;
    let artifact_hash = r
        .take(32)
        .map_err(|_| Error::Changed)?
        .try_into()
        .map_err(|_| Error::Changed)?;
    let commitment_hash = r
        .take(32)
        .map_err(|_| Error::Changed)?
        .try_into()
        .map_err(|_| Error::Changed)?;
    r.end().map_err(|_| Error::Changed)?;
    Ok((
        PublicationBoundary {
            scope,
            publication_revision,
            source_generation,
            artifact_hash,
            commitment_hash,
        },
        key,
    ))
}
