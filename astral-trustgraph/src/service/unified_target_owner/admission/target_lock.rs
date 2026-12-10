//! Bounded same-writer target observations for a candidate SDK write.

use std::{
    future::Future,
    pin::Pin,
    time::{Duration, Instant},
};

use astral_sdk_contracts::UnifiedResourceFacts;
use sqlx::{MySql, Transaction};

use super::{
    UnifiedSdkAdmissionError as Error, UnifiedSdkLocalWrite, UnifiedSdkMappedAdmission,
    UnifiedSdkWriteReplayLock,
};

const MAX_TARGET_LOCK_WAIT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
#[error("local business target is unavailable")]
pub struct UnifiedSdkLocalTargetError;

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
#[error("local business write staging is unavailable")]
pub struct UnifiedSdkLocalStageError;

/// Deployment-trusted business owner. Only use the provided transaction and
/// actual local input, stage the business source and its audit, and return the
/// exact durable postcondition digest. Never commit, use another connection,
/// access the network or emit an external side effect. All writers and this
/// implementation must be independently audited and fenced.
pub trait UnifiedSdkLocalBusinessWriter: Send + Sync {
    fn registration_digest(&self) -> [u8; 32];

    fn stage<'a, 'db>(
        &'a self,
        transaction: &'a mut Transaction<'db, MySql>,
        local: &'a UnifiedSdkLocalWrite<'_>,
    ) -> Pin<Box<dyn Future<Output = Result<[u8; 32], UnifiedSdkLocalStageError>> + Send + 'a>>
    where
        'db: 'a;
}

/// Deployment-trusted owner implementation. It must use only the provided
/// writer transaction to lock and read the exact real target; the selector is
/// never proof of its own owner/tenant/version. It must not call networks,
/// publish messages, mutate business state, or use another connection. The
/// host must independently audit the implementation and all competing writers.
pub trait UnifiedSdkLocalTargetOwner: Send + Sync {
    fn registration_digest(&self) -> [u8; 32];

    fn lock_and_read<'a, 'db>(
        &'a self,
        transaction: &'a mut Transaction<'db, MySql>,
        selector: &'a UnifiedResourceFacts,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<UnifiedResourceFacts, UnifiedSdkLocalTargetError>>
                + Send
                + 'a,
        >,
    >
    where
        'db: 'a;
}

/// Retains the original replay/mapping transaction while borrowing the actual
/// local input and trusted owner. It is not an ALLOW or a commit receipt.
pub struct UnifiedSdkLocalTargetLock<'a, 'db, 'r, 'o> {
    replay: UnifiedSdkWriteReplayLock<'a, 'db, 'r>,
    local: &'o UnifiedSdkLocalWrite<'o>,
    owner: &'o dyn UnifiedSdkLocalTargetOwner,
    timeout: Duration,
}

impl<'db> UnifiedSdkLocalTargetLock<'_, 'db, '_, '_> {
    pub fn transaction(&mut self) -> &mut Transaction<'db, MySql> {
        self.replay.transaction()
    }

    pub fn local(&self) -> &UnifiedSdkLocalWrite<'_> {
        self.local
    }

    pub(crate) fn admission(&self) -> &UnifiedSdkMappedAdmission {
        self.local.admission
    }

    pub(crate) fn actor(&self) -> astral_types::unified_authorization::CandidateIdentity {
        self.replay.actor()
    }

    pub(crate) fn token(&self) -> policy_engine::unified_rules::CandidateTokenSession {
        self.replay.token()
    }

    pub(crate) fn rule_sets(&self) -> &[astral_types::unified_authorization::AuthorizationId] {
        self.replay.rule_sets()
    }

    pub(crate) fn observed_at(&self) -> i64 {
        self.replay.observed_at()
    }

    /// The business source may have changed, so only recheck immutable local
    /// input and the held replay/time guard after an owner has staged it.
    pub(crate) async fn recheck_after_stage(&mut self) -> Result<(), Error> {
        self.local.recheck()?;
        self.replay.recheck().await?;
        self.local.recheck()
    }

    pub(crate) async fn stage_business(
        &mut self,
        writer: &dyn UnifiedSdkLocalBusinessWriter,
    ) -> Result<[u8; 32], Error> {
        let registration = self.local.admission.registration_digest();
        if registration == [0; 32] || writer.registration_digest() != registration {
            return Err(Error::Invalid);
        }
        let local = self.local;
        let result =
            tokio::time::timeout(self.timeout, writer.stage(self.replay.transaction(), local))
                .await
                .map_err(|_| Error::Unavailable)?
                .map_err(|_| Error::Unavailable)?;
        if result == [0; 32] {
            return Err(Error::Unavailable);
        }
        Ok(result)
    }

    /// Repeat the actual byte checks and exact target read while retaining the
    /// same transaction and original nonce deadline. Any failure requires the
    /// caller to roll back and discard its connection.
    pub async fn recheck(&mut self) -> Result<(), Error> {
        let started = Instant::now();
        let result = self.recheck_inner().await;
        metrics::histogram!("astral_unified_sdk_local_target_lock_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_sdk_local_target_lock_total", "outcome" => if result.is_ok() { "matched" } else { "unavailable" })
            .increment(1);
        result
    }

    async fn recheck_inner(&mut self) -> Result<(), Error> {
        let expected_registration = self.local.admission.registration_digest();
        if expected_registration == [0; 32]
            || self.owner.registration_digest() != expected_registration
            || !std::ptr::eq(self.replay.write(), self.local.write())
        {
            return Err(Error::Invalid);
        }
        self.local.recheck()?;
        self.replay.recheck().await?;
        let observed = tokio::time::timeout(
            self.timeout,
            self.owner
                .lock_and_read(self.replay.transaction(), self.local.context().facts),
        )
        .await
        .map_err(|_| Error::Unavailable)?
        .map_err(|_| Error::Unavailable)?;
        if &observed != self.local.context().facts {
            return Err(Error::Unavailable);
        }
        self.local.recheck()?;
        self.replay.recheck().await
    }
}

impl UnifiedSdkMappedAdmission {
    /// Consume a replay guard that already holds the matching mapping/session
    /// transaction, and ask the configured local owner to lock and read its
    /// real target. The owner is trusted code, not an untrusted request field.
    pub async fn lock_local_target<'a, 'db, 'r, 'o>(
        &self,
        replay: UnifiedSdkWriteReplayLock<'a, 'db, 'r>,
        local: &'o UnifiedSdkLocalWrite<'o>,
        owner: &'o dyn UnifiedSdkLocalTargetOwner,
        timeout: Duration,
    ) -> Result<UnifiedSdkLocalTargetLock<'a, 'db, 'r, 'o>, Error> {
        if timeout.is_zero()
            || timeout > MAX_TARGET_LOCK_WAIT
            || !std::ptr::eq(self, local.admission)
            || replay.instance_id != self.inner.instance_id
            || !std::ptr::eq(replay.write(), local.write())
        {
            return Err(Error::Invalid);
        }
        let mut target = UnifiedSdkLocalTargetLock {
            replay,
            local,
            owner,
            timeout,
        };
        target.recheck().await?;
        Ok(target)
    }
}
