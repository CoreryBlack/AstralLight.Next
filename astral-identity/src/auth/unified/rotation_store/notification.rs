//! Canonical invalidation bytes for the exact session rotation operation.

use astral_mq::unified_session_fence::{
    SessionFenceContext, SessionFenceKind, UnifiedSessionFence, UnifiedSessionFencePayload,
};
use sha2::{Digest, Sha256};

use super::{SessionRotationCommitError, SessionRotationIntent};

pub(super) fn notification(
    intent: &SessionRotationIntent,
    context: &SessionFenceContext,
    recorded_at: i64,
) -> Result<(Vec<u8>, [u8; 32]), SessionRotationCommitError> {
    let payload = UnifiedSessionFencePayload {
        kind: SessionFenceKind::CardSwitch,
        user_id: intent.source_identity.user_id,
        identity_card_id: intent.source_identity.identity_card_id,
        session_id: intent.next_session.session_id,
        family_id: intent.next_session.family_id,
        previous_user_card_id: intent.source_identity.user_card_id,
        previous_tenant_id: intent.source_identity.tenant_id,
        target_user_card_id: intent.target_identity.user_card_id,
        target_tenant_id: intent.target_identity.tenant_id,
        previous_session_version: intent.previous_session_version.get(),
        session_version: intent.next_session.generation.get(),
        previous_session_epoch: intent.previous_session_epoch.get(),
        session_epoch: intent.next_session.epoch.get(),
    };
    let bytes = UnifiedSessionFence::new(intent.operation_id, payload, context, recorded_at)
        .and_then(|event| event.encode())
        .map_err(|_| SessionRotationCommitError::Unknown)?;
    let digest = Sha256::digest(&bytes).into();
    Ok((bytes, digest))
}
