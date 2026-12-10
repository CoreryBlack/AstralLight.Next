//! Transaction-bound SDK read mapping and nonce guards; not a read permit.
use astral_db::{
    unified_candidate::LockedAuthenticatedActorPolicyScope,
    unified_sdk_mapping::{LockedSdkMappingSources, SdkMappingCaptureInput},
    unified_sdk_replay::LockedUnifiedSdkReplay,
};
use astral_types::unified_authorization::{AuthorizationId, CandidateIdentity};
use policy_engine::{
    unified_rules::{CandidateTokenSession, TargetDependency},
    UnifiedRequestKind,
};
use sqlx::{MySql, Transaction};
use std::time::{Duration, Instant};

use super::{
    UnifiedSdkAdmissionError as Error, UnifiedSdkAdmittedRequest, UnifiedSdkLocalTargetOwner,
    UnifiedSdkMappedAdmission,
};

/// Holds exact mappings and authenticated actor scope in one writer transaction.
/// No target, policy decision or business content has yet been established.
pub struct UnifiedSdkReadMappingLock<'a, 'db, 'r> {
    mappings: LockedSdkMappingSources<'a, 'db>,
    request: &'r UnifiedSdkAdmittedRequest,
    actor: CandidateIdentity,
    token: CandidateTokenSession,
    rule_sets: Vec<AuthorizationId>,
    instance_id: [u8; 16],
}

/// The exact original read and its live nonce, held with the mapping locks.
/// Neither the guard nor the nonce constitutes an ALLOW or a read receipt.
pub struct UnifiedSdkReadReplayLock<'a, 'db, 'r> {
    replay: LockedUnifiedSdkReplay<'a, 'db, 'r>,
    request: &'r UnifiedSdkAdmittedRequest,
    actor: CandidateIdentity,
    token: CandidateTokenSession,
    rule_sets: Vec<AuthorizationId>,
    instance_id: [u8; 16],
}

/// Target facts are repeatedly read by the trusted owner in the same writer
/// transaction. This guard still grants neither policy ALLOW nor data access.
pub struct UnifiedSdkReadTargetLock<'a, 'db, 'r, 'o> {
    replay: UnifiedSdkReadReplayLock<'a, 'db, 'r>,
    admission: &'r UnifiedSdkMappedAdmission,
    owner: &'o dyn UnifiedSdkLocalTargetOwner,
    registration: [u8; 32],
    timeout: Duration,
}

fn is_read(request: &UnifiedSdkAdmittedRequest) -> bool {
    request.bound.kind() == UnifiedRequestKind::Read
        && matches!(
            request.envelope.signed_request().request.method.as_str(),
            "GET" | "HEAD"
        )
}

impl UnifiedSdkMappedAdmission {
    /// Start from the exact session and actor already locked by the caller;
    /// do not use an external mapping snapshot or a write request as a read.
    pub async fn lock_read_mapping_sources<'a, 'db, 'r>(
        &'r self,
        request: &'r UnifiedSdkAdmittedRequest,
        actor: &'a mut LockedAuthenticatedActorPolicyScope<'_, 'db>,
    ) -> Result<UnifiedSdkReadMappingLock<'a, 'db, 'r>, Error> {
        if request.instance_id != self.inner.instance_id
            || !is_read(request)
            || !request.is_current()
            || request.bound.identity() != actor.actor()
            || request.bound.token() != actor.token()
        {
            return Err(Error::Unavailable);
        }
        let identity = actor.actor();
        let token = actor.token();
        let rule_sets = actor.rule_sets().to_vec();
        let mappings = self
            .mappings
            .lock_sources_in_transaction(
                actor.transaction(),
                SdkMappingCaptureInput {
                    envelope: &request.envelope,
                    registration_digest: self.inner.owner.registration_digest(),
                },
                request.mapping,
            )
            .await
            .map_err(|_| Error::Unavailable)?;
        Ok(UnifiedSdkReadMappingLock {
            mappings,
            request,
            actor: identity,
            token,
            rule_sets,
            instance_id: self.inner.instance_id,
        })
    }

    /// Recheck held mapping facts for precisely the original read.
    pub async fn recheck_read_mapping_sources(
        &self,
        request: &UnifiedSdkAdmittedRequest,
        mappings: &mut UnifiedSdkReadMappingLock<'_, '_, '_>,
    ) -> Result<(), Error> {
        if request.instance_id != self.inner.instance_id
            || mappings.instance_id != self.inner.instance_id
            || !std::ptr::eq(mappings.request, request)
            || !is_read(request)
            || !request.is_current()
            || mappings.actor != request.bound.identity()
            || mappings.token != request.bound.token()
            || mappings.mappings.candidate() != request.mapping
            || !mappings.mappings.matches_envelope(&request.envelope)
        {
            return Err(Error::Unavailable);
        }
        self.mappings
            .recheck_locked_sources(
                &mut mappings.mappings,
                SdkMappingCaptureInput {
                    envelope: &request.envelope,
                    registration_digest: self.inner.owner.registration_digest(),
                },
            )
            .await
            .map_err(|_| Error::Unavailable)
    }

    /// Lock the existing nonce and its capacity/clock records on the exact
    /// actor/mapping transaction. No new claim is inserted here.
    pub async fn lock_read_replay<'a, 'db, 'r>(
        &'r self,
        request: &'r UnifiedSdkAdmittedRequest,
        mappings: &'a mut UnifiedSdkReadMappingLock<'_, 'db, '_>,
    ) -> Result<UnifiedSdkReadReplayLock<'a, 'db, 'r>, Error> {
        if request.instance_id != self.inner.instance_id
            || mappings.instance_id != self.inner.instance_id
            || !std::ptr::eq(mappings.request, request)
            || !is_read(request)
            || !request.is_current()
            || mappings.actor != request.bound.identity()
            || mappings.token != request.bound.token()
            || mappings.mappings.candidate() != request.mapping
            || !mappings.mappings.matches_envelope(&request.envelope)
        {
            return Err(Error::Unavailable);
        }
        let actor = mappings.actor;
        let token = mappings.token;
        let rule_sets = mappings.rule_sets.clone();
        let replay = self
            .inner
            .replay
            .lock_receipt_in_transaction(mappings.mappings.transaction(), &request.replay_receipt)
            .await
            .map_err(|_| Error::Unavailable)?;
        Ok(UnifiedSdkReadReplayLock {
            replay,
            request,
            actor,
            token,
            rule_sets,
            instance_id: self.inner.instance_id,
        })
    }

    /// The independently trusted owner must lock and read the actual source
    /// using this transaction, not trust fields from the signed request.
    pub async fn lock_read_target<'a, 'db, 'r, 'o>(
        &'r self,
        replay: UnifiedSdkReadReplayLock<'a, 'db, 'r>,
        owner: &'o dyn UnifiedSdkLocalTargetOwner,
        timeout: Duration,
    ) -> Result<UnifiedSdkReadTargetLock<'a, 'db, 'r, 'o>, Error> {
        if replay.instance_id != self.inner.instance_id
            || timeout.is_zero()
            || timeout > Duration::from_secs(5)
            || !replay.request.bound.requires_fresh_target_observation()
            || replay.request.bound.target_dependency() == TargetDependency::TypeOnly
        {
            return Err(Error::Invalid);
        }
        let registration = self.registration_digest();
        if registration == [0; 32] || owner.registration_digest() != registration {
            return Err(Error::Invalid);
        }
        let mut target = UnifiedSdkReadTargetLock {
            replay,
            admission: self,
            owner,
            registration,
            timeout,
        };
        target.recheck().await?;
        Ok(target)
    }
}

impl<'db> UnifiedSdkReadReplayLock<'_, 'db, '_> {
    pub fn transaction(&mut self) -> &mut Transaction<'db, MySql> {
        self.replay.transaction()
    }
    pub fn request(&self) -> &UnifiedSdkAdmittedRequest {
        self.request
    }
    pub fn actor(&self) -> CandidateIdentity {
        self.actor
    }
    pub fn token(&self) -> CandidateTokenSession {
        self.token
    }
    pub fn rule_sets(&self) -> &[AuthorizationId] {
        &self.rule_sets
    }
    pub fn observed_at(&self) -> i64 {
        self.replay.observed_at()
    }

    /// Recheck the original claim and deadline while retaining this transaction.
    pub async fn recheck(&mut self) -> Result<(), Error> {
        if self.request.instance_id != self.instance_id
            || !is_read(self.request)
            || !self.request.is_current()
            || self.request.bound.identity() != self.actor
            || self.request.bound.token() != self.token
        {
            return Err(Error::Unavailable);
        }
        self.replay
            .recheck()
            .await
            .map_err(|_| Error::Unavailable)?;
        if !self.request.is_current() {
            return Err(Error::Unavailable);
        }
        Ok(())
    }
}

impl<'db> UnifiedSdkReadTargetLock<'_, 'db, '_, '_> {
    pub fn transaction(&mut self) -> &mut Transaction<'db, MySql> {
        self.replay.transaction()
    }
    pub fn request(&self) -> &UnifiedSdkAdmittedRequest {
        self.replay.request()
    }
    pub fn actor(&self) -> CandidateIdentity {
        self.replay.actor()
    }
    pub fn token(&self) -> CandidateTokenSession {
        self.replay.token()
    }
    pub fn rule_sets(&self) -> &[AuthorizationId] {
        self.replay.rule_sets()
    }
    pub fn observed_at(&self) -> i64 {
        self.replay.observed_at()
    }
    pub(crate) fn admission(&self) -> &UnifiedSdkMappedAdmission {
        self.admission
    }

    /// Check the current target facts before each policy capture and after a
    /// protected read. The caller must roll back on error or cancellation.
    pub async fn recheck(&mut self) -> Result<(), Error> {
        let started = Instant::now();
        let result = self.recheck_inner().await;
        metrics::histogram!("astral_unified_sdk_read_target_lock_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_sdk_read_target_lock_total", "outcome" => if result.is_ok() { "matched" } else { "unavailable" }).increment(1);
        result
    }

    async fn recheck_inner(&mut self) -> Result<(), Error> {
        if self.registration == [0; 32]
            || self.owner.registration_digest() != self.registration
            || self.admission.registration_digest() != self.registration
        {
            return Err(Error::Invalid);
        }
        self.replay.recheck().await?;
        let facts = self.replay.request().signed_request().request.facts.clone();
        let observed = tokio::time::timeout(
            self.timeout,
            self.owner.lock_and_read(self.replay.transaction(), &facts),
        )
        .await
        .map_err(|_| Error::Unavailable)?
        .map_err(|_| Error::Unavailable)?;
        if observed != facts {
            return Err(Error::Unavailable);
        }
        self.replay.recheck().await
    }
}
