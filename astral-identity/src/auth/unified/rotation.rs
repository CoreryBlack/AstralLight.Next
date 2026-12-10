//! Bind the exact two prepared credentials to one uncommitted switch intent.

use std::num::NonZeroU64;

use astral_db::{
    unified_candidate::{CaptureCoverage, CardCandidateCapture},
    unified_session_candidate::{
        LockedSessionSwitchCandidate, RefreshSessionCandidate, SessionSwitchCandidate,
    },
};
use astral_types::unified_authorization::{AuthorizationId, CandidateIdentity, ValidityWindow};
use policy_engine::unified_rules::CandidateSessionBinding;
use sha2::{Digest, Sha256};

use super::{
    PreparedUnifiedAccess, PreparedUnifiedRefresh, UnifiedAccessIssuer, UnifiedIssueError,
    UnifiedRefreshIssuer,
};

/// Transaction input only. Credential digests are sensitive and must not be logged.
pub struct SessionRotationIntent {
    pub operation_id: AuthorizationId,
    pub source_identity: CandidateIdentity,
    pub target_identity: CandidateIdentity,
    pub previous_refresh_token_id: AuthorizationId,
    pub previous_refresh_generation: NonZeroU64,
    pub previous_session_version: NonZeroU64,
    pub previous_session_epoch: NonZeroU64,
    pub source_valid_until: i64,
    pub identity_generation: NonZeroU64,
    pub target_card_generation: NonZeroU64,
    pub target_identity_validity: Option<ValidityWindow>,
    pub target_card_validity: Option<ValidityWindow>,
    pub next_session: CandidateSessionBinding,
    pub new_refresh_token_id: AuthorizationId,
    pub access_expires_at: u64,
    pub refresh_expires_at: u64,
    pub access_token_digest: [u8; 32],
    pub refresh_token_digest: [u8; 32],
    pub source_session_facts_hash: [u8; 32],
    pub switch_digest: [u8; 32],
    pub intent_digest: [u8; 32],
    pub coverage: CaptureCoverage,
}

/// Token bytes stay private. A database receipt alone cannot deliver credentials:
/// current owner coverage, topology, eligibility and runtime checks are separate.
pub struct PreparedSessionRotation {
    intent: SessionRotationIntent,
    access: PreparedUnifiedAccess,
    refresh: PreparedUnifiedRefresh,
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum SessionRotationCheckError {
    #[error("reloaded session or card facts are unavailable or invalid")]
    InvalidCandidate,
    #[error("session, card or prepared credentials changed")]
    Changed,
    #[error("prepared credential is outside its validity window")]
    Expired,
}

impl PreparedSessionRotation {
    pub fn intent(&self) -> &SessionRotationIntent {
        &self.intent
    }

    pub fn access_claims(&self) -> &astral_common::unified_gateway::UnifiedAccessClaims {
        self.access.claims()
    }

    pub fn refresh_claims(&self) -> &astral_common::unified_gateway::UnifiedRefreshClaims {
        self.refresh.claims()
    }

    /// Kept inside the Identity owner; extracting bytes is not delivery proof.
    pub(super) fn into_tokens(self) -> (PreparedUnifiedAccess, PreparedUnifiedRefresh) {
        (self.access, self.refresh)
    }

    /// Compare reloaded candidates against the exact prepared switch and tokens.
    /// A successful comparison remains Unknown coverage and is not a commit or
    /// admission proof; a writer must perform it on locked authoritative rows.
    pub fn check_reloaded_candidates(
        &self,
        source: &RefreshSessionCandidate,
        target: &CardCandidateCapture,
        observed_at: i64,
    ) -> Result<CaptureCoverage, SessionRotationCheckError> {
        self.check_token_time(observed_at)?;
        let reloaded = source
            .prepare_switch_candidate(
                target,
                self.intent.operation_id,
                self.intent.next_session.token_id,
                self.intent.new_refresh_token_id,
                observed_at,
            )
            .map_err(|_| SessionRotationCheckError::InvalidCandidate)?;
        self.check_reloaded_switch(reloaded)
    }

    /// Recheck the prepared token bytes against target and refresh rows locked
    /// in the caller's still-open transaction. This still returns Unknown;
    /// external eligibility and an atomic durable commit are separate gates.
    pub fn check_locked_candidates(
        &self,
        locked: &LockedSessionSwitchCandidate<'_, '_>,
        observed_at: i64,
    ) -> Result<CaptureCoverage, SessionRotationCheckError> {
        self.check_token_time(observed_at)?;
        let reloaded = locked
            .source()
            .prepare_locked_switch_candidate(
                locked.target(),
                self.intent.operation_id,
                self.intent.next_session.token_id,
                self.intent.new_refresh_token_id,
                observed_at,
            )
            .map_err(|_| SessionRotationCheckError::InvalidCandidate)?;
        self.check_reloaded_switch(reloaded)
    }

    fn check_reloaded_switch(
        &self,
        reloaded: SessionSwitchCandidate,
    ) -> Result<CaptureCoverage, SessionRotationCheckError> {
        let access_digest: [u8; 32] = Sha256::digest(self.access.token.as_bytes()).into();
        let refresh_digest: [u8; 32] = Sha256::digest(self.refresh.token.as_bytes()).into();
        let mut hash = Sha256::new();
        hash.update(b"astrallight/unified-identity/session-rotation-intent/1\0");
        hash.update(reloaded.switch_digest);
        hash.update(access_digest);
        hash.update(refresh_digest);
        let digest: [u8; 32] = hash.finalize().into();
        let same = astral_common::middleware::constant_time_eq;
        if !same(&reloaded.switch_digest, &self.intent.switch_digest)
            || !same(&access_digest, &self.intent.access_token_digest)
            || !same(&refresh_digest, &self.intent.refresh_token_digest)
            || !same(&digest, &self.intent.intent_digest)
        {
            return Err(SessionRotationCheckError::Changed);
        }
        Ok(match (self.intent.coverage, reloaded.coverage) {
            (CaptureCoverage::Unknown, CaptureCoverage::Unknown) => CaptureCoverage::Unknown,
        })
    }

    fn check_token_time(&self, observed_at: i64) -> Result<(), SessionRotationCheckError> {
        let at = u64::try_from(observed_at).map_err(|_| SessionRotationCheckError::Expired)?;
        if at < self.access.claims.iat
            || at >= self.access.claims.exp
            || at < self.refresh.claims.iat
            || at >= self.refresh.claims.exp
        {
            return Err(SessionRotationCheckError::Expired);
        }
        Ok(())
    }
}

/// Produce both credentials and bind their exact bytes to the stable operation.
/// This does not prove the supplied switch candidate, authenticate refresh, or
/// commit any database state; there is deliberately no public delivery method.
pub fn prepare_session_rotation(
    switch: SessionSwitchCandidate,
    access_issuer: &UnifiedAccessIssuer,
    refresh_issuer: &UnifiedRefreshIssuer,
) -> Result<PreparedSessionRotation, UnifiedIssueError> {
    prepare_session_rotation_at(
        switch,
        access_issuer,
        refresh_issuer,
        jsonwebtoken::get_current_timestamp(),
    )
}

/// The transaction owner supplies a time bounded by its freshly checked
/// writer clock and local clock; preparation alone remains untrusted.
pub(super) fn prepare_session_rotation_at(
    switch: SessionSwitchCandidate,
    access_issuer: &UnifiedAccessIssuer,
    refresh_issuer: &UnifiedRefreshIssuer,
    now: u64,
) -> Result<PreparedSessionRotation, UnifiedIssueError> {
    if !switch.has_valid_integrity() {
        return Err(UnifiedIssueError::InvalidContext);
    }
    if astral_common::middleware::constant_time_eq(
        &access_issuer.key_fingerprint,
        &refresh_issuer.core.key_fingerprint,
    ) || access_issuer.kid == refresh_issuer.core.kid
        || access_issuer.audience == refresh_issuer.core.audience
    {
        return Err(UnifiedIssueError::InvalidProfile);
    }
    // Both credentials must expire before the source session or either target
    // card expires, even when issuer profiles have longer configured TTLs.
    // These fields are part of the switch digest and must be rechecked under
    // the writer's locks; local time and preparation remain no delivery proof.
    let observed_at = i64::try_from(now).map_err(|_| UnifiedIssueError::InvalidTime)?;
    if switch
        .target_identity_validity
        .is_some_and(|window| !window.contains(observed_at))
        || switch
            .target_card_validity
            .is_some_and(|window| !window.contains(observed_at))
    {
        return Err(UnifiedIssueError::InvalidTime);
    }
    let mut cap =
        u64::try_from(switch.source_valid_until).map_err(|_| UnifiedIssueError::InvalidTime)?;
    for until in [
        switch
            .target_identity_validity
            .and_then(|window| window.until),
        switch.target_card_validity.and_then(|window| window.until),
    ]
    .into_iter()
    .flatten()
    {
        cap = cap.min(u64::try_from(until).map_err(|_| UnifiedIssueError::InvalidTime)?);
    }
    let refresh = refresh_issuer.prepare_capped(
        switch.target_identity.user_id,
        switch.next_session,
        switch.new_refresh_token_id,
        now,
        cap,
    )?;
    let access = access_issuer.prepare_capped(
        switch.target_identity,
        switch.next_session,
        now,
        refresh.claims.exp,
    )?;
    let access_token_digest: [u8; 32] = Sha256::digest(access.token.as_bytes()).into();
    let refresh_token_digest: [u8; 32] = Sha256::digest(refresh.token.as_bytes()).into();
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-identity/session-rotation-intent/1\0");
    hash.update(switch.switch_digest);
    hash.update(access_token_digest);
    hash.update(refresh_token_digest);
    let intent = SessionRotationIntent {
        operation_id: switch.operation_id,
        source_identity: switch.source_identity,
        target_identity: switch.target_identity,
        previous_refresh_token_id: switch.previous_refresh_token_id,
        previous_refresh_generation: switch.previous_refresh_generation,
        previous_session_version: switch.previous_session_version,
        previous_session_epoch: switch.previous_session_epoch,
        source_valid_until: switch.source_valid_until,
        identity_generation: switch.identity_generation,
        target_card_generation: switch.target_card_generation,
        target_identity_validity: switch.target_identity_validity,
        target_card_validity: switch.target_card_validity,
        next_session: switch.next_session,
        new_refresh_token_id: switch.new_refresh_token_id,
        access_expires_at: access.claims.exp,
        refresh_expires_at: refresh.claims.exp,
        access_token_digest,
        refresh_token_digest,
        source_session_facts_hash: switch.source_session_facts_hash,
        switch_digest: switch.switch_digest,
        intent_digest: hash.finalize().into(),
        coverage: switch.coverage,
    };
    Ok(PreparedSessionRotation {
        intent,
        access,
        refresh,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use astral_common::{
        config::JwtTokenProfile,
        unified_gateway::{UnifiedAccessVerifier, UnifiedRefreshVerifier},
    };
    use astral_db::{
        unified_candidate::{CandidateSourceGenerations, CardCandidateCapture, SourceRulesCapture},
        unified_session_candidate::RefreshSessionCandidate,
    };
    use astral_types::unified_authorization::{
        IdentityCardRecord, TenantRecord, UserCardRecord, UserCardState, UserRecord,
    };
    use std::collections::BTreeMap;

    fn id(value: u8) -> AuthorizationId {
        AuthorizationId::from_bytes([value; 16])
    }

    fn profiles() -> (JwtTokenProfile, JwtTokenProfile) {
        let access = JwtTokenProfile {
            algorithm: "HS256".into(),
            secret: "access-test-secret-at-least-32-bytes".into(),
            kid: "access".into(),
            issuer: "identity".into(),
            audience: "astral-api".into(),
            expiry_seconds: 900,
            ..Default::default()
        };
        let refresh = JwtTokenProfile {
            algorithm: "HS256".into(),
            secret: "refresh-test-secret-at-least-32-bytes".into(),
            kid: "refresh".into(),
            issuer: "identity".into(),
            audience: "astral-session".into(),
            expiry_seconds: 1800,
            ..Default::default()
        };
        (access, refresh)
    }

    fn fixtures() -> (RefreshSessionCandidate, CardCandidateCapture, i64) {
        let one = NonZeroU64::MIN;
        let source_identity = CandidateIdentity {
            user_id: id(1),
            identity_card_id: id(2),
            user_card_id: id(3),
            tenant_id: id(4),
        };
        let target_identity = CandidateIdentity {
            user_id: id(1),
            identity_card_id: id(2),
            user_card_id: id(5),
            tenant_id: id(6),
        };
        let now = jsonwebtoken::get_current_timestamp() as i64;
        let source = RefreshSessionCandidate {
            identity: source_identity,
            session_id: id(7),
            family_id: id(8),
            refresh_token_id: id(9),
            session_version: one,
            session_epoch: one,
            refresh_generation: one,
            valid_until: now + 60,
            source_facts_hash: [1; 32],
            coverage: CaptureCoverage::Unknown,
        };
        let target = CardCandidateCapture {
            observed_at: now,
            requested: target_identity,
            user: Some(UserRecord {
                user_id: id(1),
                state: astral_types::unified_authorization::LifecycleState::Active,
            }),
            identity_card: Some(IdentityCardRecord {
                identity_card_id: id(2),
                user_id: id(1),
                state: astral_types::unified_authorization::LifecycleState::Active,
                validity: None,
            }),
            user_card: Some(UserCardRecord {
                user_card_id: id(5),
                user_id: id(1),
                tenant_id: id(6),
                state: UserCardState::Active,
                validity: None,
            }),
            tenant: Some(TenantRecord {
                tenant_id: id(6),
                parent_tenant_id: None,
                state: astral_types::unified_authorization::LifecycleState::Active,
            }),
            bindings: vec![],
            rules: SourceRulesCapture {
                binding_confirmations: BTreeMap::new(),
                rule_sets: BTreeMap::new(),
            },
            registry: None,
            generations: CandidateSourceGenerations {
                identity: Some(one),
                binding_set: Some(one),
                registry: None,
                tenant_tree: None,
            },
            coverage: CaptureCoverage::Unknown,
        };
        (source, target, now)
    }

    fn switch() -> SessionSwitchCandidate {
        let (source, target, now) = fixtures();
        source
            .prepare_switch_candidate(&target, id(10), id(11), id(12), now)
            .unwrap()
    }

    #[test]
    fn rotation_binds_both_credentials_to_one_switch_without_delivering_them() {
        let (access_profile, refresh_profile) = profiles();
        let access_issuer = UnifiedAccessIssuer::new(&access_profile).unwrap();
        let refresh_issuer = UnifiedRefreshIssuer::new(&refresh_profile).unwrap();
        let rotation = prepare_session_rotation(switch(), &access_issuer, &refresh_issuer).unwrap();
        let access = UnifiedAccessVerifier::new(&access_profile)
            .unwrap()
            .verify(&rotation.access.token)
            .unwrap();
        let refresh = UnifiedRefreshVerifier::new(&refresh_profile)
            .unwrap()
            .verify(&rotation.refresh.token)
            .unwrap();
        assert_eq!(access.candidate_identity(), rotation.intent.target_identity);
        assert_eq!(
            access.candidate_token_session().binding,
            rotation.intent.next_session
        );
        assert_eq!(
            refresh.claims().token_id,
            rotation.intent.new_refresh_token_id
        );
        assert_eq!(
            *refresh.token_digest(),
            rotation.intent.refresh_token_digest
        );
        assert_eq!(rotation.intent.coverage, CaptureCoverage::Unknown);
    }

    #[test]
    fn switch_credentials_never_outlive_the_source_or_either_target_card() {
        let (access_profile, refresh_profile) = profiles();
        let access_issuer = UnifiedAccessIssuer::new(&access_profile).unwrap();
        let refresh_issuer = UnifiedRefreshIssuer::new(&refresh_profile).unwrap();
        for limiting_fact in 0..3 {
            let (mut source, mut target, now) = fixtures();
            let boundary = now + 40;
            source.valid_until = if limiting_fact == 0 {
                boundary
            } else {
                now + 90
            };
            target.identity_card.as_mut().unwrap().validity = Some(ValidityWindow {
                from: None,
                until: Some(if limiting_fact == 1 {
                    boundary
                } else {
                    now + 80
                }),
            });
            target.user_card.as_mut().unwrap().validity = Some(ValidityWindow {
                from: None,
                until: Some(if limiting_fact == 2 {
                    boundary
                } else {
                    now + 70
                }),
            });
            let candidate = source
                .prepare_switch_candidate(&target, id(10), id(11), id(12), now)
                .unwrap();
            let prepared =
                prepare_session_rotation(candidate, &access_issuer, &refresh_issuer).unwrap();
            assert_eq!(prepared.access_claims().exp, boundary as u64);
            assert_eq!(prepared.refresh_claims().exp, boundary as u64);
            assert_eq!(
                prepared.check_reloaded_candidates(&source, &target, boundary),
                Err(SessionRotationCheckError::Expired)
            );
        }
    }

    #[test]
    fn modified_switch_metadata_is_rejected_before_signing() {
        let (access_profile, refresh_profile) = profiles();
        let mut switch = switch();
        switch.target_card_generation = NonZeroU64::new(2).unwrap();
        assert!(matches!(
            prepare_session_rotation(
                switch,
                &UnifiedAccessIssuer::new(&access_profile).unwrap(),
                &UnifiedRefreshIssuer::new(&refresh_profile).unwrap()
            ),
            Err(UnifiedIssueError::InvalidContext)
        ));
    }

    #[test]
    fn access_and_refresh_must_not_share_signing_material() {
        let (access_profile, mut refresh_profile) = profiles();
        refresh_profile.secret = access_profile.secret.clone();
        let result = prepare_session_rotation(
            switch(),
            &UnifiedAccessIssuer::new(&access_profile).unwrap(),
            &UnifiedRefreshIssuer::new(&refresh_profile).unwrap(),
        );
        assert!(matches!(result, Err(UnifiedIssueError::InvalidProfile)));
    }

    #[test]
    fn reloaded_facts_must_still_match_before_any_future_transaction() {
        let (mut source, mut target, now) = fixtures();
        let (access_profile, refresh_profile) = profiles();
        let switch = source
            .prepare_switch_candidate(&target, id(10), id(11), id(12), now)
            .unwrap();
        let rotation = prepare_session_rotation(
            switch,
            &UnifiedAccessIssuer::new(&access_profile).unwrap(),
            &UnifiedRefreshIssuer::new(&refresh_profile).unwrap(),
        )
        .unwrap();
        let checked_at = rotation.access.claims.iat.max(rotation.refresh.claims.iat) as i64;
        assert_eq!(
            rotation
                .check_reloaded_candidates(&source, &target, checked_at)
                .unwrap(),
            CaptureCoverage::Unknown
        );
        source.source_facts_hash[0] ^= 1;
        assert_eq!(
            rotation.check_reloaded_candidates(&source, &target, checked_at),
            Err(SessionRotationCheckError::Changed)
        );
        source.source_facts_hash[0] ^= 1;
        target.generations.binding_set = NonZeroU64::new(2);
        assert_eq!(
            rotation.check_reloaded_candidates(&source, &target, checked_at),
            Err(SessionRotationCheckError::Changed)
        );
        assert_eq!(
            rotation.check_reloaded_candidates(&source, &target, rotation.access.claims.exp as i64),
            Err(SessionRotationCheckError::Expired)
        );
    }
}
