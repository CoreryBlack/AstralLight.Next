//! Compare the registry and tenant-tree generations used by policy.
use super::{CandidateContentImage, Error};
use crate::unified_candidate::CardCandidateCapture;

/// The local registry was reconstructed from every indexed resource/action
/// row. Its content hash is a cryptographic comparison, not exact byte proof.
pub fn compare_policy_registry(
    image: &CandidateContentImage,
    source: &CardCandidateCapture,
    resource: &str,
    action: &str,
) -> Result<(), Error> {
    let index = image.policy_index.as_ref().ok_or(Error::Inconsistent)?;
    let local = index.registry.as_ref().ok_or(Error::Inconsistent)?;
    let tenant_tree = index.tenant_tree_generation.ok_or(Error::Inconsistent)?;
    let captured = source.registry.as_ref().ok_or(Error::Inconsistent)?;
    if source.generations.registry != Some(local.generation())
        || source.generations.tenant_tree != Some(tenant_tree)
        || local.generation() != captured.generation()
        || local.content_hash() != captured.content_hash()
        || local.lookup(resource, action) != captured.lookup(resource, action)
    {
        return Err(Error::Inconsistent);
    }
    Ok(())
}
