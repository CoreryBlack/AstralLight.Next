//! Session-plan checks on an independently compared candidate image.
//!
//! The outer comparison still proves only that these exact bytes matched. It
//! does not prove every writer was fenced, that all scope effects are complete,
//! or that the node may serve; those remain protocol and owner responsibilities.

use std::time::Duration;

use astral_types::unified_authorization::{SessionFenceKind, SessionFenceScopeKind};

use super::{
    compare_publication_checked_content, ContentComparisonError, ContentFamily,
    ContentMatchObservation, ContentMirror, PublicationCheckedContentSnapshot,
};

fn id(value: &[u8]) -> Result<[u8; 16], ContentComparisonError> {
    let value: [u8; 16] = value
        .try_into()
        .map_err(|_| ContentComparisonError::Unknown)?;
    if value == [0; 16] {
        return Err(ContentComparisonError::Unknown);
    }
    Ok(value)
}

fn generation(value: &[u8]) -> Result<u64, ContentComparisonError> {
    let value = u64::from_be_bytes(
        value
            .try_into()
            .map_err(|_| ContentComparisonError::Unknown)?,
    );
    if value == 0 || value == u64::MAX {
        return Err(ContentComparisonError::Unknown);
    }
    Ok(value)
}

fn session_lifecycle(value: u8) -> Result<u8, ContentComparisonError> {
    match value {
        1 | 2 => Ok(value),
        _ => Err(ContentComparisonError::Unknown),
    }
}

fn expected_session_value(
    plan: &astral_types::unified_authorization::SessionFenceMaterial,
) -> Result<Vec<u8>, ContentComparisonError> {
    let credential = plan
        .credential_id()
        .map(|value| value.as_bytes().to_vec())
        .unwrap_or_else(|| [0; 16].to_vec());
    let credential_generation = plan
        .credential_generation()
        .map_or([0; 8], |value| value.get().to_be_bytes());
    let mut value = vec![1, ContentFamily::Sessions as u8];
    for item in [
        plan.user_id().as_bytes(),
        plan.identity_card_id().as_bytes(),
        plan.target_user_card_id().as_bytes(),
        plan.target_tenant_id().as_bytes(),
        plan.family_id().as_bytes(),
        credential.as_slice(),
    ] {
        value.extend_from_slice(&id(item)?);
    }
    value.extend_from_slice(&credential_generation);
    value.extend_from_slice(&plan.session_version().get().to_be_bytes());
    value.extend_from_slice(&plan.session_epoch().get().to_be_bytes());
    value.push(1);
    value.extend_from_slice(&[0; 8]);
    Ok(value)
}

fn validate_session_plan(
    image: &super::CandidateContentImage,
    plan: &astral_types::unified_authorization::SessionFenceMaterial,
) -> Result<(), ContentComparisonError> {
    let session = image
        .get(ContentFamily::Sessions, plan.session_id().as_bytes())
        .ok_or(ContentComparisonError::Unknown)?;
    if session.len() != 131 {
        return Err(ContentComparisonError::Unknown);
    }
    let stored_expiry = generation(&session[123..131])?;
    if stored_expiry == u64::MAX - 1 || session[122] != session_lifecycle(session[122])? {
        return Err(ContentComparisonError::Unknown);
    }
    // Expiry is a trusted-time policy at serving, not a plan target. Bind all
    // durable lifecycle/generation facts exactly and leave the timestamp only
    // bounded by the candidate TTL and the caller's later serving checks.
    let expected = expected_session_value(plan)?;
    if plan.credential_id().is_some() {
        if session[2..122] != expected[2..122] {
            return Err(ContentComparisonError::Unknown);
        }
    } else {
        if session[2..98] != expected[2..98] || session[106..122] != expected[106..122] {
            return Err(ContentComparisonError::Unknown);
        }
    }
    let family = image
        .get(ContentFamily::SessionFamilies, plan.family_id().as_bytes())
        .ok_or(ContentComparisonError::Unknown)?;
    if family.len() != 74 || family[2..18] != *plan.user_id().as_bytes() {
        return Err(ContentComparisonError::Unknown);
    }
    let credential = plan
        .credential_id()
        .ok_or(ContentComparisonError::Unknown)?;
    let credential_row = image
        .get(ContentFamily::CredentialStates, credential.as_bytes())
        .ok_or(ContentComparisonError::Unknown)?;
    if credential_row.len() != 28
        || credential_row[2..18] != *plan.user_id().as_bytes()
        || generation(&credential_row[19..27])?
            != plan
                .credential_generation()
                .ok_or(ContentComparisonError::Unknown)?
                .get()
    {
        return Err(ContentComparisonError::Unknown);
    }
    for family_id in plan.affected_families() {
        let family = image
            .get(ContentFamily::SessionFamilies, family_id.as_bytes())
            .ok_or(ContentComparisonError::Unknown)?;
        if family.len() != 74 || family[2..18] != *plan.user_id().as_bytes() {
            return Err(ContentComparisonError::Unknown);
        }
    }
    for scope in plan.scopes().map_err(|_| ContentComparisonError::Unknown)? {
        match scope.kind() {
            SessionFenceScopeKind::Session if scope.id() != plan.session_id() => {
                return Err(ContentComparisonError::Unknown)
            }
            SessionFenceScopeKind::SessionFamily
                if scope.id() != plan.family_id()
                    && !plan.affected_families().contains(&scope.id()) =>
            {
                return Err(ContentComparisonError::Unknown)
            }
            SessionFenceScopeKind::Session | SessionFenceScopeKind::SessionFamily => {}
            SessionFenceScopeKind::PrincipalSessions => {
                return Err(ContentComparisonError::Unknown)
            }
        }
    }
    if plan.kind() == SessionFenceKind::CredentialRevoke {
        let expected_scopes: std::collections::BTreeSet<_> =
            plan.affected_families().iter().copied().collect();
        let actual_scopes: std::collections::BTreeSet<_> = plan
            .scopes()
            .map_err(|_| ContentComparisonError::Unknown)?
            .iter()
            .filter(|scope| scope.kind() == SessionFenceScopeKind::SessionFamily)
            .map(|scope| scope.id())
            .collect();
        if expected_scopes != actual_scopes {
            return Err(ContentComparisonError::Unknown);
        }
    }
    Ok(())
}

/// Compare the complete candidate image, then bind the exact plan's durable
/// session target rows. This result is not APPLIED and never releases a fence.
pub fn compare_session_plan_content(
    mirror: &ContentMirror,
    snapshot: &PublicationCheckedContentSnapshot,
    plan: &astral_types::unified_authorization::SessionFenceMaterial,
    timeout: Duration,
) -> Result<ContentMatchObservation, ContentComparisonError> {
    let content = compare_publication_checked_content(mirror, snapshot, timeout)?;
    let image = snapshot
        .snapshot()
        .image()
        .ok_or(ContentComparisonError::Unknown)?;
    if content.writer_fingerprint() != plan.database_fingerprint() {
        return Err(ContentComparisonError::Unknown);
    }
    validate_session_plan(image, plan)?;
    if !content.is_current(mirror) {
        return Err(ContentComparisonError::Unknown);
    }
    Ok(content)
}
