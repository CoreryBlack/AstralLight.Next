//! Transaction boundary for source writes covered by the independent rollback
//! witness.
//!
//! A protected write reserves the next witness transition first, stages the
//! source marker in the same SQL transaction as the caller's data changes, and
//! only returns from `commit` after the witness records the exact source
//! transition. If the caller rolls back its data transaction, the coordinator
//! commits the marker by itself so the durable reservation is still closed.
//!
//! This type is a boundary, not a retrofit: every source DML path must receive
//! and commit/rollback this wrapper. Direct pool execution, autocommit writes,
//! worker connections, and transactions created outside this coordinator are
//! not covered until migrated.

use std::fmt;
use std::{sync::Arc, time::Duration};

use futures_util::{
    future::BoxFuture,
    stream::{self, BoxStream},
    StreamExt, TryStreamExt,
};
use sqlx::{Database, Describe, Either, Execute, Executor, MySql, MySqlPool, Transaction};

use astral_types::unified_authorization::{
    AuthorizationId, RollbackTransition, SignedRollbackTransition,
};

use crate::{
    unified_rollback_roots::{RollbackRootSigner, RootKeySchedule},
    unified_rollback_source::{
        compare_rollback_observations, RollbackSourceWriter, SourceRollbackObservation,
    },
    unified_rollback_witness::{
        completion_signature_message, IndependentRollbackWitness, WitnessError,
        WitnessOperationObservation,
    },
    UnifiedDatabaseAuthority,
};

/// One process-owned source writer and its pinned independent witness.
pub struct RollbackProtectedWriteCoordinator {
    source_pool: MySqlPool,
    source_authority: UnifiedDatabaseAuthority,
    source_writer: RollbackSourceWriter,
    witness: IndependentRollbackWitness,
    roots: RootKeySchedule,
    signer: Arc<dyn RollbackRootSigner>,
    timeout: Duration,
}

impl RollbackProtectedWriteCoordinator {
    pub fn new(
        source_pool: MySqlPool,
        source_authority: UnifiedDatabaseAuthority,
        witness: IndependentRollbackWitness,
        roots: RootKeySchedule,
        signer: Arc<dyn RollbackRootSigner>,
        timeout: Duration,
    ) -> Result<Self, WitnessError> {
        if timeout.is_zero()
            || timeout > Duration::from_secs(30)
            || roots.source_authority() != &source_authority.fingerprint()
            || roots.witness_authority() == &[0; 32]
        {
            return Err(WitnessError::Conflict);
        }
        let source_writer = RollbackSourceWriter::new_with_root_schedule(
            source_authority.clone(),
            roots.clone(),
            timeout,
        )?;
        if !source_writer.matches_witness(&source_authority.fingerprint(), &roots.genesis_root()) {
            return Err(WitnessError::Conflict);
        }
        Ok(Self {
            source_pool,
            source_authority,
            source_writer,
            witness,
            roots,
            signer,
            timeout,
        })
    }

    /// Recover any prior interrupted reservation before admitting another
    /// write. A pending transition is completed only after its exact marker is
    /// visible in the source database.
    pub async fn recover_pending(&self) -> Result<(), WitnessError> {
        let head = self.witness.observe_head().await?;
        let Some(operation) = head.pending_operation else {
            return Ok(());
        };
        let recovered = self.witness.recover_operation(operation).await?;
        if recovered.observation() != WitnessOperationObservation::Pending
            || recovered.signed().transition.operation_id() != operation
            || recovered.witness_fingerprint() != self.roots.witness_authority()
            || recovered.root_key() != &self.roots.genesis_root()
            || recovered.signed().transition.source_authority()
                != &self.source_authority.fingerprint()
        {
            return Err(WitnessError::Unknown);
        }
        self.complete_reserved(recovered.signed(), true)
            .await
            .map(|_| ())
    }

    /// Start one source transaction after reserving its independent witness
    /// transition. Callers must route all DML and the final `commit` or
    /// `rollback` through the returned wrapper. The domain owner supplies a
    /// stable business operation ID and canonical mutation digest so an
    /// ambiguous result can be reconciled without replaying business SQL.
    pub async fn begin(
        &self,
        operation_id: AuthorizationId,
        mutation_digest: [u8; 32],
    ) -> Result<RollbackProtectedTransaction<'_>, WitnessError> {
        if operation_id.as_bytes() == &[0; 16] || mutation_digest == [0; 32] {
            return Err(WitnessError::Conflict);
        }
        let signed = self
            .reserve_transition(operation_id, mutation_digest)
            .await?;
        let mut tx = self
            .source_pool
            .begin()
            .await
            .map_err(|_| WitnessError::Unknown)?;
        if let Err(error) = self.source_writer.stage_transition(&mut tx, &signed).await {
            let _ = tx.rollback().await;
            return Err(error);
        }
        Ok(RollbackProtectedTransaction {
            coordinator: self,
            transaction: tx,
            operation_id,
            mutation_digest,
            signed: Some(signed),
        })
    }

    /// Open a transaction without advancing the witness yet. The first DML
    /// executed through the returned SQLx executor reserves and stages its
    /// marker in this transaction; a read-only transaction commits without
    /// consuming a witness generation.
    pub async fn begin_lazy(
        &self,
        operation_id: AuthorizationId,
        mutation_digest: [u8; 32],
    ) -> Result<RollbackProtectedTransaction<'_>, WitnessError> {
        if operation_id.as_bytes() == &[0; 16] || mutation_digest == [0; 32] {
            return Err(WitnessError::Conflict);
        }
        let transaction = self
            .source_pool
            .begin()
            .await
            .map_err(|_| WitnessError::Unknown)?;
        Ok(RollbackProtectedTransaction {
            coordinator: self,
            transaction,
            operation_id,
            mutation_digest,
            signed: None,
        })
    }

    async fn reserve_transition(
        &self,
        operation_id: AuthorizationId,
        mutation_digest: [u8; 32],
    ) -> Result<SignedRollbackTransition, WitnessError> {
        self.recover_pending().await?;
        let keyset = self.witness.observe_current_keyset().await?;
        if keyset.witness_fingerprint() != self.roots.witness_authority()
            || keyset.keys().source_authority() != &self.source_authority.fingerprint()
            || keyset.root_key() != &self.roots.genesis_root()
        {
            return Err(WitnessError::Conflict);
        }
        let previous = self.observe_source().await?;
        compare_rollback_observations(&previous, keyset.head())?;
        let generation = previous.checkpoint.generation.get();
        if self.signer.public_key() != self.roots.root_at(generation).to_bytes()
            || keyset.root_key() != &self.roots.genesis_root()
        {
            return Err(WitnessError::Conflict);
        }

        let transition = RollbackTransition::prepare(
            self.source_authority.fingerprint(),
            operation_id,
            previous.checkpoint,
            mutation_digest,
            *keyset.keys().commitment(),
        )
        .map_err(|_| WitnessError::Conflict)?;
        let signed = SignedRollbackTransition {
            signature: self.signer.sign_digest(&transition.signature_message())?,
            transition,
        };
        self.roots.verify_transition(&signed)?;

        if let Err(reserve_error) = self.witness.reserve(&signed, keyset.keys()).await {
            let recovered = self
                .witness
                .recover_operation(operation_id)
                .await
                .map_err(|_| reserve_error)?;
            if recovered.signed() != &signed
                || recovered.observation() != WitnessOperationObservation::Pending
            {
                return Err(WitnessError::Unknown);
            }
        }
        let reserved = self.witness.observe_reserved(operation_id).await?;
        if reserved.signed() != &signed || !reserved.is_live() {
            return Err(WitnessError::Unknown);
        }

        Ok(signed)
    }

    async fn observe_source(&self) -> Result<SourceRollbackObservation, WitnessError> {
        tokio::time::timeout(self.timeout, async {
            let mut tx = self
                .source_pool
                .begin()
                .await
                .map_err(|_| WitnessError::Unknown)?;
            let observation = self.source_writer.observe_in_transaction(&mut tx).await;
            let rollback = tx.rollback().await;
            let observation = observation?;
            rollback.map_err(|_| WitnessError::Unknown)?;
            Ok(observation)
        })
        .await
        .unwrap_or(Err(WitnessError::Unknown))
    }

    async fn complete_reserved(
        &self,
        signed: &SignedRollbackTransition,
        close_uncommitted_attempt: bool,
    ) -> Result<bool, WitnessError> {
        self.roots.verify_transition(signed)?;
        if signed.transition.source_authority() != &self.source_authority.fingerprint()
            || ![
                self.roots
                    .root_at(signed.transition.previous().generation.get())
                    .to_bytes(),
                self.roots
                    .root_at(signed.transition.next().generation.get())
                    .to_bytes(),
            ]
            .contains(&self.signer.public_key())
        {
            return Err(WitnessError::Conflict);
        }

        let recovered = self
            .witness
            .recover_operation(signed.transition.operation_id())
            .await?;
        if recovered.signed() != signed
            || recovered.witness_fingerprint() != self.roots.witness_authority()
            || recovered.root_key() != &self.roots.genesis_root()
        {
            return Err(WitnessError::Unknown);
        }
        match recovered.observation() {
            WitnessOperationObservation::Current | WitnessOperationObservation::Historical => {
                self.verify_completed_or_descendant(signed).await?;
                return Ok(true);
            }
            WitnessOperationObservation::Pending => {}
        }

        let mut source = self.observe_source().await?;
        let business_committed = source.checkpoint == *signed.transition.next()
            && source.operation_id == Some(signed.transition.operation_id());
        if source.checkpoint == *signed.transition.previous() {
            if !close_uncommitted_attempt {
                // COMMIT was attempted, but its marker is not visible. The
                // caller cannot report success or replay business SQL from
                // this observation. Leave the durable reservation pending;
                // the next recovery pass closes the known-uncommitted attempt
                // marker-only, after the original transaction has resolved.
                return Err(WitnessError::Unknown);
            }
            // The original business transaction may have rolled back or its
            // caller explicitly requested rollback. Advance only the marker
            // now; never replay the business SQL.
            let mut tx = self
                .source_pool
                .begin()
                .await
                .map_err(|_| WitnessError::Unknown)?;
            let staged = self.source_writer.stage_transition(&mut tx, signed).await;
            match staged {
                Ok(()) => {
                    let _commit = tx.commit().await;
                }
                Err(_) => {
                    let _ = tx.rollback().await;
                }
            }
            source = self.observe_source().await?;
        }
        if source.checkpoint != *signed.transition.next()
            || source.operation_id != Some(signed.transition.operation_id())
        {
            return Err(WitnessError::Unknown);
        }

        let reservation = self
            .witness
            .observe_reserved(signed.transition.operation_id())
            .await?;
        if reservation.signed() != signed || !reservation.is_live() {
            return Err(WitnessError::Unknown);
        }
        let completion = self
            .signer
            .sign_digest(&completion_signature_message(&signed.transition))?;
        self.roots
            .verify_completion(&signed.transition, &completion)?;
        if self.witness.finalize(signed, &completion).await.is_err() {
            // Finalization may have committed while its response was lost.
            // Accept only an exact current or historical operation record.
            let recovered = self
                .witness
                .recover_operation(signed.transition.operation_id())
                .await
                .map_err(|_| WitnessError::Unknown)?;
            if recovered.signed() != signed
                || recovered.witness_fingerprint() != self.roots.witness_authority()
                || recovered.root_key() != &self.roots.genesis_root()
                || !matches!(
                    recovered.observation(),
                    WitnessOperationObservation::Current | WitnessOperationObservation::Historical
                )
            {
                return Err(WitnessError::Unknown);
            }
        }
        self.verify_completed_or_descendant(signed).await?;
        Ok(business_committed)
    }

    async fn verify_completed_or_descendant(
        &self,
        signed: &SignedRollbackTransition,
    ) -> Result<(), WitnessError> {
        let recovered = self
            .witness
            .recover_operation(signed.transition.operation_id())
            .await?;
        if recovered.signed() != signed
            || recovered.witness_fingerprint() != self.roots.witness_authority()
            || recovered.root_key() != &self.roots.genesis_root()
            || !matches!(
                recovered.observation(),
                WitnessOperationObservation::Current | WitnessOperationObservation::Historical
            )
        {
            return Err(WitnessError::Unknown);
        }
        let source = self.observe_source().await?;
        let head = self.witness.observe_head().await?;
        if head.pending_operation.is_none() {
            return compare_rollback_observations(&source, &head);
        }

        // Another writer may reserve the next transition immediately after
        // this operation finalizes. Verify that its exact predecessor is the
        // current witness head and that the source is either before or after
        // that staged marker; do not mistake the new PENDING operation for a
        // failure of the completed one.
        let pending_id = head.pending_operation.ok_or(WitnessError::Unknown)?;
        let pending = self.witness.recover_operation(pending_id).await?;
        if pending.observation() != WitnessOperationObservation::Pending
            || pending.witness_fingerprint() != self.roots.witness_authority()
            || pending.root_key() != &self.roots.genesis_root()
            || pending.signed().transition.previous() != &head.checkpoint
            || (source.checkpoint != head.checkpoint
                && source.checkpoint != *pending.signed().transition.next())
            || source.checkpoint.generation < signed.transition.next().generation
        {
            return Err(WitnessError::Unknown);
        }
        Ok(())
    }
}

/// A caller-owned source transaction whose commit is closed by an independent
/// witness transition. It implements SQLx's executor interface directly and
/// does not expose the underlying connection or transaction, so callers
/// cannot start a nested transaction or bypass the witness-aware
/// `commit`/`rollback` methods.
pub struct RollbackProtectedTransaction<'a> {
    coordinator: &'a RollbackProtectedWriteCoordinator,
    transaction: Transaction<'static, MySql>,
    operation_id: AuthorizationId,
    mutation_digest: [u8; 32],
    signed: Option<SignedRollbackTransition>,
}

/// Durable disposition observed after the caller requested rollback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RollbackOutcome {
    /// The business transaction was rolled back; only its monotonic marker was
    /// committed to close the witness reservation.
    RolledBack,
    /// The source marker is visible, so the business transaction committed
    /// despite the caller's rollback request or lost response.
    Committed,
}

impl fmt::Debug for RollbackProtectedTransaction<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RollbackProtectedTransaction")
            .field("operation_id", &self.operation_id())
            .finish_non_exhaustive()
    }
}

impl RollbackProtectedTransaction<'_> {
    pub fn operation_id(&self) -> AuthorizationId {
        self.operation_id
    }

    async fn activate(&mut self) -> Result<(), WitnessError> {
        if self.signed.is_some() {
            return Ok(());
        }
        let signed = self
            .coordinator
            .reserve_transition(self.operation_id, self.mutation_digest)
            .await?;
        self.signed = Some(signed.clone());
        self.coordinator
            .source_writer
            .stage_transition(&mut self.transaction, &signed)
            .await
    }

    pub async fn commit(self) -> Result<(), WitnessError> {
        let Self {
            coordinator,
            transaction,
            signed,
            ..
        } = self;
        let Some(signed) = signed else {
            return transaction
                .commit()
                .await
                .map_err(|_| WitnessError::Unknown);
        };
        let _commit = transaction.commit().await;
        if coordinator.complete_reserved(&signed, false).await? {
            Ok(())
        } else {
            Err(WitnessError::Unknown)
        }
    }

    pub async fn rollback(self) -> Result<RollbackOutcome, WitnessError> {
        let Self {
            coordinator,
            transaction,
            signed,
            ..
        } = self;
        if let Some(signed) = signed {
            transaction
                .rollback()
                .await
                .map_err(|_| WitnessError::Unknown)?;
            Ok(if coordinator.complete_reserved(&signed, true).await? {
                RollbackOutcome::Committed
            } else {
                RollbackOutcome::RolledBack
            })
        } else {
            transaction
                .rollback()
                .await
                .map_err(|_| WitnessError::Unknown)?;
            Ok(RollbackOutcome::RolledBack)
        }
    }
}

impl<'c> Executor<'c> for &'c mut RollbackProtectedTransaction<'_> {
    type Database = MySql;

    fn fetch_many<'e, 'q: 'e, E>(
        self,
        query: E,
    ) -> BoxStream<
        'e,
        Result<Either<<MySql as Database>::QueryResult, <MySql as Database>::Row>, sqlx::Error>,
    >
    where
        'c: 'e,
        E: 'q + Execute<'q, MySql>,
    {
        let kind = match validate_protected_sql(query.sql()) {
            Ok(kind) => kind,
            Err(message) => {
                return stream::once(std::future::ready(Err(sqlx::Error::Protocol(
                    message.to_owned(),
                ))))
                .boxed();
            }
        };
        if kind == ProtectedStatementKind::ReadOnly {
            return (&mut *self.transaction).fetch_many(query);
        }
        stream::once(async move {
            self.activate()
                .await
                .map_err(|_| sqlx::Error::Protocol("rollback witness activation failed".into()))?;
            let rows = (&mut *self.transaction)
                .fetch_many(query)
                .try_collect::<Vec<_>>()
                .await?;
            Ok::<_, sqlx::Error>(stream::iter(rows.into_iter().map(Ok::<_, sqlx::Error>)))
        })
        .try_flatten()
        .boxed()
    }

    fn fetch_optional<'e, 'q: 'e, E>(
        self,
        query: E,
    ) -> BoxFuture<'e, Result<Option<<MySql as Database>::Row>, sqlx::Error>>
    where
        'c: 'e,
        E: 'q + Execute<'q, MySql>,
    {
        let kind = match validate_protected_sql(query.sql()) {
            Ok(kind) => kind,
            Err(message) => {
                return Box::pin(std::future::ready(Err(sqlx::Error::Protocol(
                    message.to_owned(),
                ))));
            }
        };
        if kind == ProtectedStatementKind::ReadOnly {
            return (&mut *self.transaction).fetch_optional(query);
        }
        Box::pin(async move {
            self.activate()
                .await
                .map_err(|_| sqlx::Error::Protocol("rollback witness activation failed".into()))?;
            (&mut *self.transaction).fetch_optional(query).await
        })
    }

    fn prepare_with<'e, 'q: 'e>(
        self,
        sql: &'q str,
        parameters: &'e [<MySql as Database>::TypeInfo],
    ) -> BoxFuture<'e, Result<<MySql as Database>::Statement<'q>, sqlx::Error>>
    where
        'c: 'e,
    {
        if let Err(message) = validate_protected_sql(sql) {
            return Box::pin(std::future::ready(Err(sqlx::Error::Protocol(
                message.to_owned(),
            ))));
        }
        (&mut *self.transaction).prepare_with(sql, parameters)
    }

    fn describe<'e, 'q: 'e>(
        self,
        sql: &'q str,
    ) -> BoxFuture<'e, Result<Describe<MySql>, sqlx::Error>>
    where
        'c: 'e,
    {
        if let Err(message) = validate_protected_sql(sql) {
            return Box::pin(std::future::ready(Err(sqlx::Error::Protocol(
                message.to_owned(),
            ))));
        }
        (&mut *self.transaction).describe(sql)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ProtectedStatementKind {
    ReadOnly,
    Write,
}

/// Reject anything outside ordinary single-statement DML and reads. In
/// particular, MySQL DDL and transaction-control statements can implicitly
/// commit an open transaction and would split the business mutation from its
/// source rollback marker.
fn validate_protected_sql(sql: &str) -> Result<ProtectedStatementKind, &'static str> {
    let bytes = sql.as_bytes();
    let mut index = 0;
    let mut first_keyword: Option<&str> = None;
    let mut statement_kind = None;
    let mut previous_keyword: Option<String> = None;
    let mut read_into_clause = false;
    let mut locking_read_clause = false;

    while index < bytes.len() {
        match bytes[index] {
            b' ' | b'\t' | b'\r' | b'\n' | b'\x0c' => index += 1,
            b'#' => skip_line_comment(bytes, &mut index),
            b'-' if bytes.get(index + 1) == Some(&b'-')
                && bytes
                    .get(index + 2)
                    .is_some_and(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control()) =>
            {
                skip_line_comment(bytes, &mut index);
            }
            b'/' if bytes.get(index + 1) == Some(&b'*') => {
                if bytes
                    .get(index + 2)
                    .is_some_and(|byte| matches!(*byte, b'!' | b'+'))
                {
                    return Err(
                        "MySQL executable comments and optimizer hints are not allowed in a protected transaction",
                    );
                }
                index += 2;
                while index + 1 < bytes.len() && !(bytes[index] == b'*' && bytes[index + 1] == b'/')
                {
                    index += 1;
                }
                if index + 1 >= bytes.len() {
                    return Err("unterminated SQL comment in a protected transaction");
                }
                index += 2;
            }
            b';' => {
                return Err("multiple SQL statements are not allowed in a protected transaction");
            }
            byte if byte.is_ascii_alphabetic() || byte == b'_' => {
                let start = index;
                index += 1;
                while bytes.get(index).is_some_and(|byte| {
                    byte.is_ascii_alphanumeric() || *byte == b'_' || *byte == b'$'
                }) {
                    index += 1;
                }
                if first_keyword.is_none() {
                    let keyword = std::str::from_utf8(&bytes[start..index])
                        .map_err(|_| "invalid SQL keyword in a protected transaction")?;
                    if !matches!(
                        keyword.to_ascii_uppercase().as_str(),
                        "SELECT"
                            | "WITH"
                            | "INSERT"
                            | "UPDATE"
                            | "DELETE"
                            | "REPLACE"
                            | "VALUES"
                            | "TABLE"
                            | "EXPLAIN"
                    ) {
                        return Err("SQL statement is not permitted in a protected transaction");
                    }
                    statement_kind = Some(match keyword.to_ascii_uppercase().as_str() {
                        "SELECT" | "TABLE" => ProtectedStatementKind::ReadOnly,
                        // A WITH clause may lead to either a query or DML.
                        // Conservatively witness it until the parser can
                        // identify the final top-level statement.
                        "WITH" | "INSERT" | "UPDATE" | "DELETE" | "REPLACE" | "VALUES"
                        | "EXPLAIN" => ProtectedStatementKind::Write,
                        _ => unreachable!("statement allowlist and classifier must agree"),
                    });
                    previous_keyword = Some(keyword.to_ascii_uppercase());
                    first_keyword = Some(keyword);
                } else {
                    let keyword = std::str::from_utf8(&bytes[start..index])
                        .map_err(|_| "invalid SQL keyword in a protected transaction")?
                        .to_ascii_uppercase();
                    if statement_kind == Some(ProtectedStatementKind::ReadOnly) {
                        read_into_clause |= keyword == "INTO";
                        locking_read_clause |= matches!(
                            (previous_keyword.as_deref(), keyword.as_str()),
                            (Some("FOR"), "UPDATE") | (Some("FOR"), "SHARE")
                        );
                        if keyword == "MODE" && previous_keyword.as_deref() == Some("SHARE") {
                            locking_read_clause = true;
                        }
                    }
                    previous_keyword = Some(keyword);
                }
            }
            b'\'' | b'"' | b'`' => {
                // Quoted text cannot begin a valid top-level statement. Once a
                // statement keyword has been seen, skip quoted values and
                // identifiers so embedded semicolons do not look like a
                // second statement.
                if first_keyword.is_none() {
                    return Err(
                        "SQL must start with a read or DML statement in a protected transaction",
                    );
                }
                let quote = bytes[index];
                index += 1;
                let mut closed = false;
                while index < bytes.len() {
                    if bytes[index] == b'\\' && quote != b'`' {
                        index = (index + 2).min(bytes.len());
                    } else if bytes[index] == quote {
                        if bytes.get(index + 1) == Some(&quote) {
                            index += 2;
                        } else {
                            index += 1;
                            closed = true;
                            break;
                        }
                    } else {
                        index += 1;
                    }
                }
                if !closed {
                    return Err("unterminated quoted value in a protected transaction");
                }
            }
            _ if first_keyword.is_none() => {
                return Err(
                    "SQL must start with a read or DML statement in a protected transaction",
                );
            }
            _ => index += 1,
        }
    }

    if first_keyword.is_none() {
        return Err("empty SQL statement in a protected transaction");
    }
    if read_into_clause {
        return Err("SELECT INTO is not allowed in a protected transaction");
    }
    if locking_read_clause {
        statement_kind = Some(ProtectedStatementKind::Write);
    }
    statement_kind.ok_or("empty SQL statement in a protected transaction")
}

fn skip_line_comment(bytes: &[u8], index: &mut usize) {
    while *index < bytes.len() && bytes[*index] != b'\n' {
        *index += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::{validate_protected_sql, ProtectedStatementKind};

    #[test]
    fn protected_executor_rejects_transaction_control_and_implicit_commits() {
        for sql in [
            "COMMIT",
            "ROLLBACK",
            "START TRANSACTION",
            "/* comment */ ALTER TABLE account ADD COLUMN role INT",
            "/*!40101 SET autocommit=1 */",
            "SELECT /*+ SET_VAR(autocommit=1) */ 1",
            "SELECT 1; COMMIT",
            "SELECT 1 /* comment */; DROP TABLE account",
            "SELECT value INTO OUTFILE '/tmp/dump.txt' FROM account",
            "CALL write_account()",
            "PREPARE p FROM 'COMMIT'",
        ] {
            assert!(validate_protected_sql(sql).is_err(), "accepted {sql:?}");
        }
    }

    #[test]
    fn protected_executor_accepts_single_dml_and_quoted_semicolons() {
        for sql in [
            "SELECT 'a;b'",
            "INSERT INTO account(name) VALUES ('a;b')",
            "WITH candidate AS (SELECT 1) UPDATE account SET name='x'",
            "-- read only\nSELECT 1",
        ] {
            assert!(validate_protected_sql(sql).is_ok(), "rejected {sql:?}");
        }
    }

    #[test]
    fn protected_executor_classifies_read_only_and_mutating_statements() {
        for sql in ["SELECT 1", "TABLE account"] {
            assert_eq!(
                validate_protected_sql(sql),
                Ok(ProtectedStatementKind::ReadOnly),
                "misclassified {sql:?}"
            );
        }
        for sql in [
            "INSERT INTO account(id) VALUES (1)",
            "UPDATE account SET name='x'",
            "DELETE FROM account WHERE id=1",
            "WITH candidate AS (SELECT 1) UPDATE account SET name='x'",
            "SELECT * FROM account FOR UPDATE",
            "SELECT * FROM account LOCK IN SHARE MODE",
            "EXPLAIN ANALYZE SELECT 1",
        ] {
            assert_eq!(
                validate_protected_sql(sql),
                Ok(ProtectedStatementKind::Write),
                "misclassified {sql:?}"
            );
        }
    }
}
