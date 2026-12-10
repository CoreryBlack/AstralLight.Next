//! Canonical correlation between a credential revocation and its actor token.
//! This digest is not a bearer credential or an authorization decision.

use astral_types::unified_authorization::AuthorizationId;
use sha2::{Digest, Sha256};

pub(super) fn request_digest(
    operation: AuthorizationId,
    user_id: AuthorizationId,
    credential_id: AuthorizationId,
    session_id: AuthorizationId,
    token_id: AuthorizationId,
    token_digest: &[u8; 32],
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-identity/credential-revocation/1\0");
    hash.update(operation.as_bytes());
    hash.update(user_id.as_bytes());
    hash.update(credential_id.as_bytes());
    hash.update(session_id.as_bytes());
    hash.update(token_id.as_bytes());
    hash.update(token_digest);
    hash.finalize().into()
}
