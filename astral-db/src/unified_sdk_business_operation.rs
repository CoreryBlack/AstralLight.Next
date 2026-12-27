//! Same-writer SDK business-operation correlation, not an admission or receipt.
//!
//! The deployment-owned business writer must write the real business source,
//! its audit, and this record in the same transaction after engine recheck.
//! The independently observed row is only a correlation aid; an owner must
//! also verify its durable source postcondition before reporting success.

use std::{
    fmt,
    time::{Duration, Instant},
};

use astral_types::unified_authorization::CandidateIdentity;
use sqlx::{Connection, MySql, MySqlPool, Row, Transaction};

use crate::{unified_authority::database_time, UnifiedDatabaseAuthority};

mod postcondition;
mod recovery_ticket;
mod schema;
pub use postcondition::{
    UnifiedSdkBusinessPostconditionError, UnifiedSdkBusinessPostconditionReader,
};
pub use recovery_ticket::{UnifiedSdkRecoveryTicketIntent, UnifiedSdkRecoveryTicketReceipt};

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum UnifiedSdkBusinessOperationError {
    #[error("invalid SDK business operation identity")]
    Invalid,
    #[error("the stable operation key is already present; reconcile it instead")]
    Duplicate,
    #[error("the application recovery ticket capacity is exhausted")]
    Capacity,
    #[error("the observed business operation differs from the original intent")]
    Conflict,
    #[error("business operation outcome is unknown")]
    Unknown,
}

/// Exact original intent and expected source result. It retains no bearer
/// token, original body, semantic metadata or external subject.
#[derive(Clone, PartialEq, Eq)]
pub struct UnifiedSdkBusinessOperation {
    app_id: String,
    operation_id: String,
    actor: CandidateIdentity,
    operation_digest: [u8; 32],
    request_digest: [u8; 32],
    result_digest: [u8; 32],
}

/// Original stable recovery identity, available before a business mutation.
/// It is correlation only; its provenance and current actor authentication
/// must be verified before any external recovery request is accepted.
#[derive(Clone, PartialEq, Eq)]
pub struct UnifiedSdkOriginalBusinessOperation {
    app_id: String,
    operation_id: String,
    actor: CandidateIdentity,
    operation_digest: [u8; 32],
    request_digest: [u8; 32],
}

impl fmt::Debug for UnifiedSdkOriginalBusinessOperation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnifiedSdkOriginalBusinessOperation")
            .finish_non_exhaustive()
    }
}

impl UnifiedSdkOriginalBusinessOperation {
    pub fn new(
        app_id: String,
        operation_id: String,
        actor: CandidateIdentity,
        operation_digest: [u8; 32],
        request_digest: [u8; 32],
    ) -> Result<Self, UnifiedSdkBusinessOperationError> {
        let validated = UnifiedSdkBusinessOperation::new(
            app_id,
            operation_id,
            actor,
            operation_digest,
            request_digest,
            [1; 32],
        )?;
        Ok(validated.original())
    }

    pub fn app_id(&self) -> &str {
        &self.app_id
    }
    pub fn operation_id(&self) -> &str {
        &self.operation_id
    }
    pub fn actor(&self) -> CandidateIdentity {
        self.actor
    }
    pub fn operation_digest(&self) -> &[u8; 32] {
        &self.operation_digest
    }
    pub fn request_digest(&self) -> &[u8; 32] {
        &self.request_digest
    }

    fn with_result(
        &self,
        result_digest: [u8; 32],
    ) -> Result<UnifiedSdkBusinessOperation, UnifiedSdkBusinessOperationError> {
        UnifiedSdkBusinessOperation::new(
            self.app_id.clone(),
            self.operation_id.clone(),
            self.actor,
            self.operation_digest,
            self.request_digest,
            result_digest,
        )
    }
}

impl fmt::Debug for UnifiedSdkBusinessOperation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnifiedSdkBusinessOperation")
            .finish_non_exhaustive()
    }
}

impl UnifiedSdkBusinessOperation {
    /// Inputs must come from the verified, locally bound write and a trusted
    /// owner result. Construction itself does not verify or authorize them.
    pub fn new(
        app_id: String,
        operation_id: String,
        actor: CandidateIdentity,
        operation_digest: [u8; 32],
        request_digest: [u8; 32],
        result_digest: [u8; 32],
    ) -> Result<Self, UnifiedSdkBusinessOperationError> {
        let valid_id = |value: &str| {
            !value.is_empty() && value.len() <= 64 && !value.chars().any(char::is_control)
        };
        if !valid_id(&app_id)
            || !valid_id(&operation_id)
            || [
                actor.user_id,
                actor.identity_card_id,
                actor.user_card_id,
                actor.tenant_id,
            ]
            .iter()
            .any(|id| id.as_bytes() == &[0; 16])
            || [operation_digest, request_digest, result_digest].contains(&[0; 32])
        {
            return Err(UnifiedSdkBusinessOperationError::Invalid);
        }
        Ok(Self {
            app_id,
            operation_id,
            actor,
            operation_digest,
            request_digest,
            result_digest,
        })
    }

    pub fn app_id(&self) -> &str {
        &self.app_id
    }
    pub fn operation_id(&self) -> &str {
        &self.operation_id
    }
    pub fn result_digest(&self) -> &[u8; 32] {
        &self.result_digest
    }

    pub fn original(&self) -> UnifiedSdkOriginalBusinessOperation {
        UnifiedSdkOriginalBusinessOperation {
            app_id: self.app_id.clone(),
            operation_id: self.operation_id.clone(),
            actor: self.actor,
            operation_digest: self.operation_digest,
            request_digest: self.request_digest,
        }
    }
}

/// A checked writer and schema. This does not prove writer fencing, complete
/// DDL visibility, failover safety or that any business owner follows the
/// same-transaction contract.
pub struct UnifiedSdkBusinessOperationStore<'a> {
    pool: &'a MySqlPool,
    authority: &'a UnifiedDatabaseAuthority,
    timeout: Duration,
}

/// The observed committed correlation row; it is neither business-source
/// verification nor proof of authorization or a client-visible response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnifiedSdkBusinessOperationObservation {
    pub recorded_at: i64,
    /// Writer clock sampled during this observation, not the COMMIT time.
    pub observed_at: i64,
}

impl<'a> UnifiedSdkBusinessOperationStore<'a> {
    /// Configured database identity, not proof of topology or writer fencing.
    pub fn writer_fingerprint(&self) -> [u8; 32] {
        self.authority.fingerprint()
    }

    pub async fn open(
        pool: &'a MySqlPool,
        authority: &'a UnifiedDatabaseAuthority,
        timeout: Duration,
    ) -> Result<Self, UnifiedSdkBusinessOperationError> {
        if timeout.is_zero() || timeout > Duration::from_secs(30) {
            return Err(UnifiedSdkBusinessOperationError::Invalid);
        }
        schema::verify(pool, authority, timeout).await?;
        Ok(Self {
            pool,
            authority,
            timeout,
        })
    }

    /// Insert only in the already-held business transaction, after the owner
    /// has staged the exact mutation. Duplicate or any error requires rollback.
    /// This function never commits and cannot establish that a source was staged.
    pub async fn record_in_transaction(
        &self,
        tx: &mut Transaction<'_, MySql>,
        intent: &UnifiedSdkBusinessOperation,
    ) -> Result<(), UnifiedSdkBusinessOperationError> {
        use UnifiedSdkBusinessOperationError as Error;
        let started = Instant::now();
        let result = tokio::time::timeout(self.timeout, async {
            self.authority.verify_in_tx(tx).await.map_err(|_| Error::Unknown)?;
            let now = database_time(tx).await.map_err(|_| Error::Unknown)?;
            let write = sqlx::query("INSERT INTO unified_auth_sdk_business_operation (app_id,operation_id,actor_user_id,actor_identity_card_id,actor_user_card_id,actor_tenant_id,operation_digest,request_digest,result_digest,recorded_at) VALUES (?,?,?,?,?,?,?,?,?,?)")
                .bind(intent.app_id.as_bytes()).bind(intent.operation_id.as_bytes())
                .bind(intent.actor.user_id.as_bytes().as_slice())
                .bind(intent.actor.identity_card_id.as_bytes().as_slice())
                .bind(intent.actor.user_card_id.as_bytes().as_slice())
                .bind(intent.actor.tenant_id.as_bytes().as_slice())
                .bind(intent.operation_digest.as_slice()).bind(intent.request_digest.as_slice())
                .bind(intent.result_digest.as_slice()).bind(now)
                .execute(&mut **tx).await;
            match write {
                Ok(result) if result.rows_affected() == 1 => (),
                Err(sqlx::Error::Database(error)) if error.is_unique_violation() => return Err(Error::Duplicate),
                _ => return Err(Error::Unknown),
            }
            self.authority.verify_in_tx(tx).await.map_err(|_| Error::Unknown)
        }).await.unwrap_or(Err(Error::Unknown));
        metrics::histogram!("astral_unified_sdk_business_record_seconds")
            .record(started.elapsed().as_secs_f64());
        result
    }

    /// The caller already inserted this exact UNIQUE key before dispatch.
    /// A locking current read on the same pinned InnoDB writer waits for
    /// that insert to commit or roll back. Never use a replica snapshot.
    pub async fn resolve_dispatched(
        &self,
        intent: &UnifiedSdkBusinessOperation,
    ) -> Result<bool, UnifiedSdkBusinessOperationError> {
        use UnifiedSdkBusinessOperationError as Error;
        tokio::time::timeout(self.timeout,async{
            let mut tx=self.pool.begin().await.map_err(|_|Error::Unknown)?;
            self.authority.verify_in_tx(&mut tx).await.map_err(|_|Error::Unknown)?;
            let present=sqlx::query("SELECT operation_id FROM unified_auth_sdk_business_operation FORCE INDEX(PRIMARY) WHERE app_id=? AND operation_id=? FOR SHARE")
                .bind(intent.app_id.as_bytes()).bind(intent.operation_id.as_bytes()).fetch_optional(&mut *tx).await.map_err(|_|Error::Unknown)?.is_some();
            if present {self.observe_record_in_transaction(&mut tx,intent,true).await?;}
            self.authority.verify_in_tx(&mut tx).await.map_err(|_|Error::Unknown)?;
            tx.rollback().await.map_err(|_|Error::Unknown)?;
            Ok(present)
        }).await.unwrap_or(Err(Error::Unknown))
    }
    /// Read the exact original record from the configured writer. Missing,
    /// timeout, or malformed rows stay UNKNOWN; this never executes a write.
    pub async fn observe(
        &self,
        intent: &UnifiedSdkBusinessOperation,
    ) -> Result<UnifiedSdkBusinessOperationObservation, UnifiedSdkBusinessOperationError> {
        use UnifiedSdkBusinessOperationError as Error;
        let started = Instant::now();
        let result = tokio::time::timeout(self.timeout, async {
            let mut connection = self.pool.acquire().await.map_err(|_| Error::Unknown)?;
            connection.close_on_drop();
            let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
            let (observation, _) = self
                .observe_record_in_transaction(&mut tx, intent, false)
                .await?;
            self.authority
                .verify_in_tx(&mut tx)
                .await
                .map_err(|_| Error::Unknown)?;
            tx.rollback().await.map_err(|_| Error::Unknown)?;
            Ok(observation)
        })
        .await
        .unwrap_or(Err(Error::Unknown));
        metrics::histogram!("astral_unified_sdk_business_observe_seconds")
            .record(started.elapsed().as_secs_f64());
        result
    }

    async fn observe_record_in_transaction(
        &self,
        tx: &mut Transaction<'_, MySql>,
        intent: &UnifiedSdkBusinessOperation,
        locking: bool,
    ) -> Result<(UnifiedSdkBusinessOperationObservation, i64), UnifiedSdkBusinessOperationError>
    {
        use UnifiedSdkBusinessOperationError as Error;
        self.authority
            .verify_in_tx(tx)
            .await
            .map_err(|_| Error::Unknown)?;
        let now = database_time(tx).await.map_err(|_| Error::Unknown)?;
        let sql = if locking {
            "SELECT actor_user_id,actor_identity_card_id,actor_user_card_id,actor_tenant_id,operation_digest,request_digest,result_digest,recorded_at FROM unified_auth_sdk_business_operation WHERE app_id=? AND operation_id=? FOR SHARE"
        } else {
            "SELECT actor_user_id,actor_identity_card_id,actor_user_card_id,actor_tenant_id,operation_digest,request_digest,result_digest,recorded_at FROM unified_auth_sdk_business_operation WHERE app_id=? AND operation_id=?"
        };
        let row = sqlx::query(sql)
            .bind(intent.app_id.as_bytes())
            .bind(intent.operation_id.as_bytes())
            .fetch_optional(&mut **tx)
            .await
            .map_err(|_| Error::Unknown)?
            .ok_or(Error::Unknown)?;
        let recorded_at: i64 = row.try_get("recorded_at").map_err(|_| Error::Unknown)?;
        if recorded_at <= 0 || recorded_at > now {
            return Err(Error::Unknown);
        }
        for (column, expected) in [
            ("actor_user_id", intent.actor.user_id.as_bytes().as_slice()),
            (
                "actor_identity_card_id",
                intent.actor.identity_card_id.as_bytes().as_slice(),
            ),
            (
                "actor_user_card_id",
                intent.actor.user_card_id.as_bytes().as_slice(),
            ),
            (
                "actor_tenant_id",
                intent.actor.tenant_id.as_bytes().as_slice(),
            ),
            ("operation_digest", intent.operation_digest.as_slice()),
            ("request_digest", intent.request_digest.as_slice()),
            ("result_digest", intent.result_digest.as_slice()),
        ] {
            let actual: Vec<u8> = row.try_get(column).map_err(|_| Error::Unknown)?;
            if actual.len() != expected.len() {
                return Err(Error::Unknown);
            }
            if actual != expected {
                return Err(Error::Conflict);
            }
        }
        Ok((
            UnifiedSdkBusinessOperationObservation {
                recorded_at,
                observed_at: now,
            },
            now,
        ))
    }

    /// Hold the exact original committed operation row under a shared lock.
    /// This proves correlation only, not policy or the owner postcondition.
    pub async fn lock_original_operation_in_transaction(
        &self,
        tx: &mut Transaction<'_, MySql>,
        original: &UnifiedSdkOriginalBusinessOperation,
    ) -> Result<UnifiedSdkBusinessOperation, UnifiedSdkBusinessOperationError> {
        use UnifiedSdkBusinessOperationError as Error;
        tokio::time::timeout(self.timeout, async {
            self.authority.verify_in_tx(tx).await.map_err(|_| Error::Unknown)?;
            let bytes: Vec<u8> = sqlx::query_scalar("SELECT result_digest FROM unified_auth_sdk_business_operation WHERE app_id=? AND operation_id=? FOR SHARE")
                .bind(original.app_id().as_bytes()).bind(original.operation_id().as_bytes())
                .fetch_optional(&mut **tx).await.map_err(|_| Error::Unknown)?.ok_or(Error::Unknown)?;
            let result: [u8;32] = bytes.try_into().map_err(|_| Error::Unknown)?;
            let operation = original.with_result(result).map_err(|_| Error::Unknown)?;
            self.observe_record_in_transaction(tx, &operation, true).await?;
            Ok(operation)
        }).await.unwrap_or(Err(Error::Unknown))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use astral_types::unified_authorization::AuthorizationId;

    fn actor() -> CandidateIdentity {
        CandidateIdentity {
            user_id: AuthorizationId::from_bytes([1; 16]),
            identity_card_id: AuthorizationId::from_bytes([2; 16]),
            user_card_id: AuthorizationId::from_bytes([3; 16]),
            tenant_id: AuthorizationId::from_bytes([4; 16]),
        }
    }

    #[test]
    fn operation_requires_complete_identity_and_redacts_debug() {
        let input = UnifiedSdkBusinessOperation::new(
            "test-app".into(),
            "sensitive-operation".into(),
            actor(),
            [1; 32],
            [2; 32],
            [3; 32],
        )
        .unwrap();
        let debug = format!("{input:?}");
        assert!(!debug.contains("test-app"));
        assert!(!debug.contains("sensitive-operation"));
        assert!(UnifiedSdkBusinessOperation::new(
            "test-app".into(),
            "op".into(),
            actor(),
            [0; 32],
            [2; 32],
            [3; 32],
        )
        .is_err());
        let mut invalid_actor = actor();
        invalid_actor.tenant_id = AuthorizationId::from_bytes([0; 16]);
        assert!(UnifiedSdkBusinessOperation::new(
            "test-app".into(),
            "op".into(),
            invalid_actor,
            [1; 32],
            [2; 32],
            [3; 32],
        )
        .is_err());
        assert!(UnifiedSdkBusinessOperation::new(
            "test-app".into(),
            "op\nnew".into(),
            actor(),
            [1; 32],
            [2; 32],
            [3; 32],
        )
        .is_err());
    }
}
