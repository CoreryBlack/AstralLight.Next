//! Candidate recovery observation from one checked writer snapshot.

use std::{future::Future, pin::Pin, time::Instant};

use sqlx::{Connection, MySql, Transaction};

use super::{
    UnifiedSdkBusinessOperation, UnifiedSdkBusinessOperationError as Error,
    UnifiedSdkBusinessOperationObservation, UnifiedSdkBusinessOperationStore,
    UnifiedSdkOriginalBusinessOperation,
};
use crate::unified_authority::database_time;

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
#[error("business postcondition is unavailable")]
pub struct UnifiedSdkBusinessPostconditionError;

/// Deployment-trusted owner. Recompute the exact durable source AND audit
/// commitment using only consistent non-locking reads in the given snapshot.
/// Never echo the expected result, mutate, access another connection or call
/// a network service. The host must pin and audit the correct implementation;
/// the type and the app-id check cannot establish an honest owner.
pub trait UnifiedSdkBusinessPostconditionReader: Send + Sync {
    fn app_id(&self) -> &str;
    fn read<'a, 'db>(
        &'a self,
        transaction: &'a mut Transaction<'db, MySql>,
        operation: &'a UnifiedSdkBusinessOperation,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<[u8; 32], UnifiedSdkBusinessPostconditionError>> + Send + 'a,
        >,
    >
    where
        'db: 'a;
}

impl UnifiedSdkBusinessOperationStore<'_> {
    /// Recover using the protected original identity even if the staged
    /// result digest was lost on process failure. Exact ledger fields and the
    /// independently recomputed source/audit digest must match in one read-only
    /// snapshot. This is not a decision about the former commit deadline.
    pub async fn observe_original_with_postcondition(
        &self,
        original: &UnifiedSdkOriginalBusinessOperation,
        reader: &dyn UnifiedSdkBusinessPostconditionReader,
    ) -> Result<
        (
            UnifiedSdkBusinessOperation,
            UnifiedSdkBusinessOperationObservation,
        ),
        Error,
    > {
        if reader.app_id() != original.app_id() {
            return Err(Error::Unknown);
        }
        let started = Instant::now();
        let result = tokio::time::timeout(self.timeout, async {
            let mut connection = self.pool.acquire().await.map_err(|_| Error::Unknown)?;
            connection.close_on_drop();
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                .execute(&mut *connection)
                .await
                .map_err(|_| Error::Unknown)?;
            let mut tx = connection
                .begin_with("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")
                .await
                .map_err(|_| Error::Unknown)?;
            let result = self
                .observe_original_in_transaction(&mut tx, original, reader)
                .await?;
            tx.rollback().await.map_err(|_| Error::Unknown)?;
            Ok(result)
        })
        .await
        .unwrap_or(Err(Error::Unknown));
        metrics::histogram!("astral_unified_sdk_business_original_recovery_seconds")
            .record(started.elapsed().as_secs_f64());
        result
    }

    /// Caller-owned transaction variant for a separately authenticated actor.
    /// The caller must hold any session locks, select REPEATABLE READ, roll back
    /// and discard on every error or timeout, and bound the total operation.
    pub async fn observe_original_in_transaction(
        &self,
        tx: &mut Transaction<'_, MySql>,
        original: &UnifiedSdkOriginalBusinessOperation,
        reader: &dyn UnifiedSdkBusinessPostconditionReader,
    ) -> Result<
        (
            UnifiedSdkBusinessOperation,
            UnifiedSdkBusinessOperationObservation,
        ),
        Error,
    > {
        if reader.app_id() != original.app_id() {
            return Err(Error::Unknown);
        }
        tokio::time::timeout(self.timeout, async {
            self.authority.verify_in_tx(tx).await.map_err(|_| Error::Unknown)?;
            let before_lookup = database_time(tx).await.map_err(|_| Error::Unknown)?;
            let result: Vec<u8> = sqlx::query_scalar("SELECT result_digest FROM unified_auth_sdk_business_operation WHERE app_id=? AND operation_id=?")
                .bind(original.app_id().as_bytes()).bind(original.operation_id().as_bytes())
                .fetch_optional(&mut **tx).await.map_err(|_| Error::Unknown)?.ok_or(Error::Unknown)?;
            let result: [u8; 32] = result.try_into().map_err(|_| Error::Unknown)?;
            let operation = original.with_result(result).map_err(|_| Error::Unknown)?;
            let (mut observation, before_owner) = self.observe_record_in_transaction(tx, &operation, false).await?;
            if before_owner < before_lookup { return Err(Error::Unknown); }
            let actual = reader.read(tx, &operation).await.map_err(|_| Error::Unknown)?;
            if actual != result { return Err(Error::Unknown); }
            let after = database_time(tx).await.map_err(|_| Error::Unknown)?;
            if after < before_owner { return Err(Error::Unknown); }
            observation.observed_at = after;
            self.authority.verify_in_tx(tx).await.map_err(|_| Error::Unknown)?;
            Ok((operation, observation))
        }).await.unwrap_or(Err(Error::Unknown))
    }

    /// Compare the exact original ledger, source and audit in one read-only
    /// snapshot. A match is only an observation, not authorization, proof of
    /// response delivery or protection against subsequent source changes.
    /// Callers must separately authenticate the original actor and pin owner.
    pub async fn observe_with_postcondition(
        &self,
        intent: &UnifiedSdkBusinessOperation,
        reader: &dyn UnifiedSdkBusinessPostconditionReader,
    ) -> Result<UnifiedSdkBusinessOperationObservation, Error> {
        if reader.app_id() != intent.app_id() {
            return Err(Error::Unknown);
        }
        let started = Instant::now();
        let result = tokio::time::timeout(self.timeout, async {
            let mut connection = self.pool.acquire().await.map_err(|_| Error::Unknown)?;
            connection.close_on_drop();
            // Both ledger and owner must use ordinary consistent reads from
            // this same snapshot. The deployment-owned reader is audited.
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                .execute(&mut *connection)
                .await
                .map_err(|_| Error::Unknown)?;
            let mut tx = connection
                .begin_with("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")
                .await
                .map_err(|_| Error::Unknown)?;
            let (mut observation, before) = self
                .observe_record_in_transaction(&mut tx, intent, false)
                .await?;
            let actual = reader
                .read(&mut tx, intent)
                .await
                .map_err(|_| Error::Unknown)?;
            if actual != *intent.result_digest() {
                return Err(Error::Unknown);
            }
            let after = database_time(&mut tx).await.map_err(|_| Error::Unknown)?;
            if after < before {
                return Err(Error::Unknown);
            }
            observation.observed_at = after;
            self.authority
                .verify_in_tx(&mut tx)
                .await
                .map_err(|_| Error::Unknown)?;
            tx.rollback().await.map_err(|_| Error::Unknown)?;
            Ok(observation)
        })
        .await
        .unwrap_or(Err(Error::Unknown));
        metrics::histogram!("astral_unified_sdk_business_postcondition_seconds")
            .record(started.elapsed().as_secs_f64());
        result
    }
}
