//! Independent commit-before-fence protocol for identity session lifecycle writes.
//!
//! These plans are not governance batches. Their signed scope set is limited to
//! the session, family, and principal request lifetimes affected by an Identity
//! operation. Durable membership and source-writer checks remain the database
//! barrier owner's responsibility.

use std::num::NonZeroU64;

use sha2::{Digest, Sha256};

use super::AuthorizationId;

/// Upper bound on the complete family inventory for one credential revoke.
pub const MAX_CREDENTIAL_FENCE_FAMILIES: usize = 1024;

fn nonzero_id(value: AuthorizationId) -> bool {
    value.as_bytes() != &[0; 16]
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum SessionFenceKind {
    Logout,
    Refresh,
    CardSwitch,
    CredentialRevoke,
    UserFactorChange,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum SessionFenceScopeKind {
    Session,
    SessionFamily,
    PrincipalSessions,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct SessionFenceScope {
    kind: SessionFenceScopeKind,
    id: AuthorizationId,
}

impl SessionFenceScope {
    fn new(kind: SessionFenceScopeKind, id: AuthorizationId) -> Result<Self, SessionFenceError> {
        if !nonzero_id(id) {
            return Err(SessionFenceError::Invalid);
        }
        Ok(Self { kind, id })
    }

    pub fn kind(&self) -> SessionFenceScopeKind {
        self.kind
    }

    pub fn id(&self) -> AuthorizationId {
        self.id
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SessionFenceError {
    #[error("session fence operation facts or generations are invalid")]
    Invalid,
    #[error("session fence plan does not match the exact operation")]
    Mismatch,
}

/// Exact before/after source facts authenticated by the Identity writer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionFenceMaterial {
    operation_id: AuthorizationId,
    database_fingerprint: [u8; 32],
    kind: SessionFenceKind,
    user_id: AuthorizationId,
    identity_card_id: AuthorizationId,
    session_id: AuthorizationId,
    family_id: AuthorizationId,
    previous_user_card_id: AuthorizationId,
    previous_tenant_id: AuthorizationId,
    target_user_card_id: AuthorizationId,
    target_tenant_id: AuthorizationId,
    previous_session_version: NonZeroU64,
    session_version: NonZeroU64,
    previous_session_epoch: NonZeroU64,
    session_epoch: NonZeroU64,
    credential_id: Option<AuthorizationId>,
    previous_credential_generation: Option<NonZeroU64>,
    credential_generation: Option<NonZeroU64>,
    affected_families: Vec<AuthorizationId>,
}

impl SessionFenceMaterial {
    #[allow(clippy::too_many_arguments)]
    pub fn prepare(
        operation_id: AuthorizationId,
        database_fingerprint: [u8; 32],
        kind: SessionFenceKind,
        user_id: AuthorizationId,
        identity_card_id: AuthorizationId,
        session_id: AuthorizationId,
        family_id: AuthorizationId,
        previous_user_card_id: AuthorizationId,
        previous_tenant_id: AuthorizationId,
        target_user_card_id: AuthorizationId,
        target_tenant_id: AuthorizationId,
        previous_session_version: NonZeroU64,
        session_version: NonZeroU64,
        previous_session_epoch: NonZeroU64,
        session_epoch: NonZeroU64,
        credential_id: Option<AuthorizationId>,
        previous_credential_generation: Option<NonZeroU64>,
        credential_generation: Option<NonZeroU64>,
        affected_families: Vec<AuthorizationId>,
    ) -> Result<Self, SessionFenceError> {
        let material = Self {
            operation_id,
            database_fingerprint,
            kind,
            user_id,
            identity_card_id,
            session_id,
            family_id,
            previous_user_card_id,
            previous_tenant_id,
            target_user_card_id,
            target_tenant_id,
            previous_session_version,
            session_version,
            previous_session_epoch,
            session_epoch,
            credential_id,
            previous_credential_generation,
            credential_generation,
            affected_families,
        };
        material.validate()?;
        Ok(material)
    }

    pub fn validate(&self) -> Result<(), SessionFenceError> {
        if !nonzero_id(self.operation_id)
            || self.database_fingerprint == [0; 32]
            || [
                self.user_id,
                self.identity_card_id,
                self.session_id,
                self.family_id,
                self.previous_user_card_id,
                self.previous_tenant_id,
                self.target_user_card_id,
                self.target_tenant_id,
            ]
            .into_iter()
            .any(|id| !nonzero_id(id))
        {
            return Err(SessionFenceError::Invalid);
        }

        let session_advanced = self.previous_session_version.get().checked_add(1)
            == Some(self.session_version.get())
            && self.previous_session_epoch.get().checked_add(1) == Some(self.session_epoch.get());
        let session_unchanged = self.previous_session_version == self.session_version
            && self.previous_session_epoch == self.session_epoch;
        let credential_facts = match (
            self.credential_id,
            self.previous_credential_generation,
            self.credential_generation,
        ) {
            (Some(id), Some(previous), Some(next)) => {
                nonzero_id(id) && previous.get().checked_add(1) == Some(next.get())
            }
            (None, None, None) => true,
            _ => false,
        };

        let valid_shape = match self.kind {
            SessionFenceKind::Logout => {
                session_advanced
                    && self.previous_user_card_id == self.target_user_card_id
                    && self.previous_tenant_id == self.target_tenant_id
                    && self.credential_id.is_none()
                    && self.affected_families.is_empty()
            }
            SessionFenceKind::Refresh => {
                session_advanced
                    && self.previous_user_card_id == self.target_user_card_id
                    && self.previous_tenant_id == self.target_tenant_id
                    && self.credential_id.is_none()
                    && self.affected_families.is_empty()
            }
            SessionFenceKind::CardSwitch => {
                session_advanced
                    && self.previous_user_card_id != self.target_user_card_id
                    && self.credential_id.is_none()
                    && self.affected_families.is_empty()
            }
            SessionFenceKind::CredentialRevoke | SessionFenceKind::UserFactorChange => {
                session_unchanged
                    && self.previous_user_card_id == self.target_user_card_id
                    && self.previous_tenant_id == self.target_tenant_id
                    && self.credential_id.is_some()
                    && credential_facts
                    && !self.affected_families.is_empty()
                    && self.affected_families.len() <= MAX_CREDENTIAL_FENCE_FAMILIES
                    && self.affected_families.iter().all(|id| nonzero_id(*id))
                    && self
                        .affected_families
                        .windows(2)
                        .all(|pair| pair[0] < pair[1])
                    && self
                        .affected_families
                        .binary_search(&self.family_id)
                        .is_ok()
            }
        };
        if !valid_shape || !credential_facts {
            return Err(SessionFenceError::Invalid);
        }
        Ok(())
    }

    pub fn operation_id(&self) -> AuthorizationId {
        self.operation_id
    }

    pub fn database_fingerprint(&self) -> &[u8; 32] {
        &self.database_fingerprint
    }

    pub fn kind(&self) -> SessionFenceKind {
        self.kind
    }

    pub fn user_id(&self) -> AuthorizationId {
        self.user_id
    }

    pub fn identity_card_id(&self) -> AuthorizationId {
        self.identity_card_id
    }

    pub fn session_id(&self) -> AuthorizationId {
        self.session_id
    }

    pub fn family_id(&self) -> AuthorizationId {
        self.family_id
    }

    pub fn previous_user_card_id(&self) -> AuthorizationId {
        self.previous_user_card_id
    }

    pub fn previous_tenant_id(&self) -> AuthorizationId {
        self.previous_tenant_id
    }

    pub fn target_user_card_id(&self) -> AuthorizationId {
        self.target_user_card_id
    }

    pub fn target_tenant_id(&self) -> AuthorizationId {
        self.target_tenant_id
    }

    pub fn previous_session_version(&self) -> NonZeroU64 {
        self.previous_session_version
    }

    pub fn session_version(&self) -> NonZeroU64 {
        self.session_version
    }

    pub fn previous_session_epoch(&self) -> NonZeroU64 {
        self.previous_session_epoch
    }

    pub fn session_epoch(&self) -> NonZeroU64 {
        self.session_epoch
    }

    pub fn credential_id(&self) -> Option<AuthorizationId> {
        self.credential_id
    }

    pub fn previous_credential_generation(&self) -> Option<NonZeroU64> {
        self.previous_credential_generation
    }

    pub fn credential_generation(&self) -> Option<NonZeroU64> {
        self.credential_generation
    }

    /// Claimed inventory; only the source owner can prove it is complete.
    pub fn affected_families(&self) -> &[AuthorizationId] {
        &self.affected_families
    }

    /// A credential plan must be checked against the complete locked source
    /// inventory before this claimed scope list can protect a source write.
    pub fn scopes(&self) -> Result<Vec<SessionFenceScope>, SessionFenceError> {
        self.validate()?;
        match self.kind {
            SessionFenceKind::Refresh | SessionFenceKind::CardSwitch => {
                Ok(vec![SessionFenceScope::new(
                    SessionFenceScopeKind::Session,
                    self.session_id,
                )?])
            }
            SessionFenceKind::Logout => Ok(vec![
                SessionFenceScope::new(SessionFenceScopeKind::Session, self.session_id)?,
                SessionFenceScope::new(SessionFenceScopeKind::SessionFamily, self.family_id)?,
            ]),
            SessionFenceKind::CredentialRevoke | SessionFenceKind::UserFactorChange => self
                .affected_families
                .iter()
                .map(|family| SessionFenceScope::new(SessionFenceScopeKind::SessionFamily, *family))
                .collect(),
        }
    }

    pub fn digest(&self) -> Result<[u8; 32], SessionFenceError> {
        self.validate()?;
        let mut hash = Sha256::new();
        hash.update(b"astrallight/unified-session-fence-plan/3\0");
        hash.update(self.operation_id.as_bytes());
        hash.update(self.database_fingerprint);
        hash.update([match self.kind {
            SessionFenceKind::Logout => 1,
            SessionFenceKind::Refresh => 2,
            SessionFenceKind::CardSwitch => 3,
            SessionFenceKind::CredentialRevoke => 4,
            SessionFenceKind::UserFactorChange => 5,
        }]);
        hash.update(self.user_id.as_bytes());
        hash.update(self.identity_card_id.as_bytes());
        hash.update(self.session_id.as_bytes());
        hash.update(self.family_id.as_bytes());
        hash.update(self.previous_user_card_id.as_bytes());
        hash.update(self.previous_tenant_id.as_bytes());
        hash.update(self.target_user_card_id.as_bytes());
        hash.update(self.target_tenant_id.as_bytes());
        hash.update(self.previous_session_version.get().to_be_bytes());
        hash.update(self.session_version.get().to_be_bytes());
        hash.update(self.previous_session_epoch.get().to_be_bytes());
        hash.update(self.session_epoch.get().to_be_bytes());
        match (
            self.credential_id,
            self.previous_credential_generation,
            self.credential_generation,
        ) {
            (Some(id), Some(previous), Some(next)) => {
                hash.update([1]);
                hash.update(id.as_bytes());
                hash.update(previous.get().to_be_bytes());
                hash.update(next.get().to_be_bytes());
            }
            (None, None, None) => hash.update([0]),
            _ => return Err(SessionFenceError::Invalid),
        }
        hash.update((self.affected_families.len() as u16).to_be_bytes());
        for scope in self.scopes()? {
            hash.update([match scope.kind {
                SessionFenceScopeKind::Session => 1,
                SessionFenceScopeKind::SessionFamily => 2,
                SessionFenceScopeKind::PrincipalSessions => 3,
            }]);
            hash.update(scope.id.as_bytes());
        }
        Ok(hash.finalize().into())
    }

    /// Versioned, bounded canonical encoding for durable storage and notices.
    pub fn encode(&self) -> Result<Vec<u8>, SessionFenceError> {
        self.validate()?;
        let mut bytes = Vec::with_capacity(245 + self.affected_families.len() * 16);
        bytes.push(3);
        bytes.extend_from_slice(self.operation_id.as_bytes());
        bytes.extend_from_slice(&self.database_fingerprint);
        bytes.push(match self.kind {
            SessionFenceKind::Logout => 1,
            SessionFenceKind::Refresh => 2,
            SessionFenceKind::CardSwitch => 3,
            SessionFenceKind::CredentialRevoke => 4,
            SessionFenceKind::UserFactorChange => 5,
        });
        for id in [
            self.user_id,
            self.identity_card_id,
            self.session_id,
            self.family_id,
            self.previous_user_card_id,
            self.previous_tenant_id,
            self.target_user_card_id,
            self.target_tenant_id,
        ] {
            bytes.extend_from_slice(id.as_bytes());
        }
        for generation in [
            self.previous_session_version,
            self.session_version,
            self.previous_session_epoch,
            self.session_epoch,
        ] {
            bytes.extend_from_slice(&generation.get().to_be_bytes());
        }
        match (
            self.credential_id,
            self.previous_credential_generation,
            self.credential_generation,
        ) {
            (Some(id), Some(previous), Some(next)) => {
                bytes.push(1);
                bytes.extend_from_slice(id.as_bytes());
                bytes.extend_from_slice(&previous.get().to_be_bytes());
                bytes.extend_from_slice(&next.get().to_be_bytes());
            }
            (None, None, None) => bytes.push(0),
            _ => return Err(SessionFenceError::Invalid),
        }
        bytes.extend_from_slice(&(self.affected_families.len() as u16).to_be_bytes());
        for family in &self.affected_families {
            bytes.extend_from_slice(family.as_bytes());
        }
        Ok(bytes)
    }

    /// Reject old formats, noncanonical inventories and oversized messages.
    pub fn decode(bytes: &[u8]) -> Result<Self, SessionFenceError> {
        const BASE_LEN: usize = 1 + 16 + 32 + 1 + (8 * 16) + (4 * 8) + 1;
        if bytes.len() < BASE_LEN + 2
            || bytes.len() > BASE_LEN + 32 + 2 + MAX_CREDENTIAL_FENCE_FAMILIES * 16
            || bytes[0] != 3
        {
            return Err(SessionFenceError::Invalid);
        }
        let mut offset = 1;
        let take = |offset: &mut usize, count: usize| {
            let start = *offset;
            *offset += count;
            &bytes[start..start + count]
        };
        let id = |offset: &mut usize| -> Result<AuthorizationId, SessionFenceError> {
            let value: [u8; 16] = take(offset, 16)
                .try_into()
                .map_err(|_| SessionFenceError::Invalid)?;
            Ok(AuthorizationId::from_bytes(value))
        };
        let generation = |offset: &mut usize| -> Result<NonZeroU64, SessionFenceError> {
            let value = u64::from_be_bytes(
                take(offset, 8)
                    .try_into()
                    .map_err(|_| SessionFenceError::Invalid)?,
            );
            NonZeroU64::new(value).ok_or(SessionFenceError::Invalid)
        };

        let operation_id = id(&mut offset)?;
        let database_fingerprint = take(&mut offset, 32)
            .try_into()
            .map_err(|_| SessionFenceError::Invalid)?;
        let kind = match take(&mut offset, 1)[0] {
            1 => SessionFenceKind::Logout,
            2 => SessionFenceKind::Refresh,
            3 => SessionFenceKind::CardSwitch,
            4 => SessionFenceKind::CredentialRevoke,
            5 => SessionFenceKind::UserFactorChange,
            _ => return Err(SessionFenceError::Invalid),
        };
        let user_id = id(&mut offset)?;
        let identity_card_id = id(&mut offset)?;
        let session_id = id(&mut offset)?;
        let family_id = id(&mut offset)?;
        let previous_user_card_id = id(&mut offset)?;
        let previous_tenant_id = id(&mut offset)?;
        let target_user_card_id = id(&mut offset)?;
        let target_tenant_id = id(&mut offset)?;
        let previous_session_version = generation(&mut offset)?;
        let session_version = generation(&mut offset)?;
        let previous_session_epoch = generation(&mut offset)?;
        let session_epoch = generation(&mut offset)?;
        let (credential_id, previous_credential_generation, credential_generation) =
            match take(&mut offset, 1)[0] {
                0 => (None, None, None),
                1 if bytes.len() >= BASE_LEN + 32 + 2 => {
                    let credential_id = id(&mut offset)?;
                    let previous = generation(&mut offset)?;
                    let next = generation(&mut offset)?;
                    (Some(credential_id), Some(previous), Some(next))
                }
                _ => return Err(SessionFenceError::Invalid),
            };
        if bytes.len() < offset + 2 {
            return Err(SessionFenceError::Invalid);
        }
        let count = u16::from_be_bytes(
            take(&mut offset, 2)
                .try_into()
                .map_err(|_| SessionFenceError::Invalid)?,
        ) as usize;
        if count > MAX_CREDENTIAL_FENCE_FAMILIES || bytes.len() != offset + count * 16 {
            return Err(SessionFenceError::Invalid);
        }
        let mut affected_families = Vec::with_capacity(count);
        for _ in 0..count {
            affected_families.push(id(&mut offset)?);
        }
        let material = Self::prepare(
            operation_id,
            database_fingerprint,
            kind,
            user_id,
            identity_card_id,
            session_id,
            family_id,
            previous_user_card_id,
            previous_tenant_id,
            target_user_card_id,
            target_tenant_id,
            previous_session_version,
            session_version,
            previous_session_epoch,
            session_epoch,
            credential_id,
            previous_credential_generation,
            credential_generation,
            affected_families,
        )?;
        if material.encode()?.as_slice() != bytes {
            return Err(SessionFenceError::Invalid);
        }
        Ok(material)
    }
}

/// A separately signed plan message proves the source Identity key approved
/// these exact lifecycle facts. It still does not prove any node has drained.
pub fn session_fence_plan_signature_message(
    material: &SessionFenceMaterial,
) -> Result<[u8; 32], SessionFenceError> {
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-session-fence-plan-signature/3\0");
    hash.update(material.digest()?);
    Ok(hash.finalize().into())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedSessionFencePlan {
    pub material: SessionFenceMaterial,
    pub signature: [u8; 64],
}

/// Request and source binding signed separately by the Identity owner. This
/// material alone is not a PolicyEngine decision or a committed PREPARE.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionFenceAdmissionMaterial {
    pub operation_id: AuthorizationId,
    pub plan_digest: [u8; 32],
    pub request_digest: [u8; 32],
    pub source_facts_digest: [u8; 32],
    pub observed_at: i64,
    pub issued_at: i64,
    pub valid_until: i64,
}

impl SessionFenceAdmissionMaterial {
    pub const ENCODED_LEN: usize = 16 + 32 * 3 + 8 * 3;

    pub fn validate_for(&self, plan: &SessionFenceMaterial) -> Result<(), SessionFenceError> {
        if self.operation_id != plan.operation_id()
            || self.plan_digest != plan.digest()?
            || self.request_digest == [0; 32]
            || self.source_facts_digest == [0; 32]
            || self.observed_at <= 0
            || self.issued_at < self.observed_at
            || self.valid_until <= self.issued_at
        {
            return Err(SessionFenceError::Mismatch);
        }
        Ok(())
    }

    pub fn signature_message(
        &self,
        plan: &SessionFenceMaterial,
    ) -> Result<[u8; 32], SessionFenceError> {
        self.validate_for(plan)?;
        let mut hash = Sha256::new();
        hash.update(b"astrallight/unified-session-fence-admission/1\0");
        hash.update(self.operation_id.as_bytes());
        hash.update(self.plan_digest);
        hash.update(self.request_digest);
        hash.update(self.source_facts_digest);
        hash.update(self.observed_at.to_be_bytes());
        hash.update(self.issued_at.to_be_bytes());
        hash.update(self.valid_until.to_be_bytes());
        Ok(hash.finalize().into())
    }

    pub fn encode(&self, plan: &SessionFenceMaterial) -> Result<Vec<u8>, SessionFenceError> {
        self.validate_for(plan)?;
        let mut bytes = Vec::with_capacity(Self::ENCODED_LEN);
        bytes.extend_from_slice(self.operation_id.as_bytes());
        bytes.extend_from_slice(&self.plan_digest);
        bytes.extend_from_slice(&self.request_digest);
        bytes.extend_from_slice(&self.source_facts_digest);
        bytes.extend_from_slice(&self.observed_at.to_be_bytes());
        bytes.extend_from_slice(&self.issued_at.to_be_bytes());
        bytes.extend_from_slice(&self.valid_until.to_be_bytes());
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8], plan: &SessionFenceMaterial) -> Result<Self, SessionFenceError> {
        if bytes.len() != Self::ENCODED_LEN {
            return Err(SessionFenceError::Invalid);
        }
        let operation_id = AuthorizationId::from_bytes(
            bytes[0..16]
                .try_into()
                .map_err(|_| SessionFenceError::Invalid)?,
        );
        let plan_digest = bytes[16..48]
            .try_into()
            .map_err(|_| SessionFenceError::Invalid)?;
        let request_digest = bytes[48..80]
            .try_into()
            .map_err(|_| SessionFenceError::Invalid)?;
        let source_facts_digest = bytes[80..112]
            .try_into()
            .map_err(|_| SessionFenceError::Invalid)?;
        let observed_at = i64::from_be_bytes(
            bytes[112..120]
                .try_into()
                .map_err(|_| SessionFenceError::Invalid)?,
        );
        let issued_at = i64::from_be_bytes(
            bytes[120..128]
                .try_into()
                .map_err(|_| SessionFenceError::Invalid)?,
        );
        let valid_until = i64::from_be_bytes(
            bytes[128..136]
                .try_into()
                .map_err(|_| SessionFenceError::Invalid)?,
        );
        let result = Self {
            operation_id,
            plan_digest,
            request_digest,
            source_facts_digest,
            observed_at,
            issued_at,
            valid_until,
        };
        result.validate_for(plan)?;
        Ok(result)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedSessionFenceAdmission {
    pub material: SessionFenceAdmissionMaterial,
    pub signature: [u8; 64],
}

impl SignedSessionFenceAdmission {
    pub const ENCODED_LEN: usize = SessionFenceAdmissionMaterial::ENCODED_LEN + 64;

    pub fn encode(&self, plan: &SessionFenceMaterial) -> Result<Vec<u8>, SessionFenceError> {
        let mut bytes = self.material.encode(plan)?;
        bytes.extend_from_slice(&self.signature);
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8], plan: &SessionFenceMaterial) -> Result<Self, SessionFenceError> {
        if bytes.len() != Self::ENCODED_LEN {
            return Err(SessionFenceError::Invalid);
        }
        let material = SessionFenceAdmissionMaterial::decode(
            &bytes[..SessionFenceAdmissionMaterial::ENCODED_LEN],
            plan,
        )?;
        let signature = bytes[SessionFenceAdmissionMaterial::ENCODED_LEN..]
            .try_into()
            .map_err(|_| SessionFenceError::Invalid)?;
        Ok(Self {
            material,
            signature,
        })
    }
}

impl SignedSessionFencePlan {
    pub fn encode(&self) -> Result<Vec<u8>, SessionFenceError> {
        let mut bytes = self.material.encode()?;
        bytes.extend_from_slice(&self.signature);
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, SessionFenceError> {
        if bytes.len() < 64 {
            return Err(SessionFenceError::Invalid);
        }
        let material_len = bytes.len() - 64;
        let material = SessionFenceMaterial::decode(&bytes[..material_len])?;
        let signature = bytes[material_len..]
            .try_into()
            .map_err(|_| SessionFenceError::Invalid)?;
        let result = Self {
            material,
            signature,
        };
        if result.encode()?.as_slice() != bytes {
            return Err(SessionFenceError::Invalid);
        }
        Ok(result)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionFenceAckPhase {
    Fenced,
    Applied,
    Aborted,
}

/// Node evidence binds local request drain to one exact signed plan and the
/// full pinned member incarnation. The database owner must persist and
/// independently reread this acknowledgement before counting it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionFenceAckMaterial {
    pub cluster_id: AuthorizationId,
    pub membership_generation: NonZeroU64,
    pub membership_digest: [u8; 32],
    pub cluster_revision: NonZeroU64,
    pub node_id: AuthorizationId,
    pub incarnation_id: AuthorizationId,
    pub node_generation: NonZeroU64,
    pub operation_id: AuthorizationId,
    pub plan_digest: [u8; 32],
    pub phase: SessionFenceAckPhase,
    pub evidence_digest: [u8; 32],
}

impl SessionFenceAckMaterial {
    pub fn validate_for(
        &self,
        plan: &SessionFenceMaterial,
        cluster_id: AuthorizationId,
        membership_generation: NonZeroU64,
        membership_digest: &[u8; 32],
        cluster_revision: NonZeroU64,
        node_id: AuthorizationId,
    ) -> Result<(), SessionFenceError> {
        if self.cluster_id != cluster_id
            || self.membership_generation != membership_generation
            || &self.membership_digest != membership_digest
            || self.cluster_revision != cluster_revision
            || self.node_id != node_id
            || !nonzero_id(self.incarnation_id)
            || self.node_generation.get() == u64::MAX
            || self.operation_id != plan.operation_id()
            || self.plan_digest != plan.digest()?
            || self.evidence_digest == [0; 32]
        {
            return Err(SessionFenceError::Mismatch);
        }
        Ok(())
    }

    pub fn signature_message(
        &self,
        plan: &SessionFenceMaterial,
        cluster_id: AuthorizationId,
        membership_generation: NonZeroU64,
        membership_digest: &[u8; 32],
        cluster_revision: NonZeroU64,
        node_id: AuthorizationId,
    ) -> Result<[u8; 32], SessionFenceError> {
        self.validate_for(
            plan,
            cluster_id,
            membership_generation,
            membership_digest,
            cluster_revision,
            node_id,
        )?;
        let mut hash = Sha256::new();
        hash.update(b"astrallight/unified-session-fence-ack/1\0");
        hash.update(self.cluster_id.as_bytes());
        hash.update(self.membership_generation.get().to_be_bytes());
        hash.update(self.membership_digest);
        hash.update(self.cluster_revision.get().to_be_bytes());
        hash.update(self.node_id.as_bytes());
        hash.update(self.incarnation_id.as_bytes());
        hash.update(self.node_generation.get().to_be_bytes());
        hash.update(self.operation_id.as_bytes());
        hash.update(self.plan_digest);
        hash.update([match self.phase {
            SessionFenceAckPhase::Fenced => 1,
            SessionFenceAckPhase::Applied => 2,
            SessionFenceAckPhase::Aborted => 3,
        }]);
        hash.update(self.evidence_digest);
        Ok(hash.finalize().into())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedSessionFenceAck {
    pub material: SessionFenceAckMaterial,
    pub signature: [u8; 64],
}
