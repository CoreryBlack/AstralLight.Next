//! Credential-authenticated card discovery; this never grants access.

use super::*;
use serde::Serialize;

const PAGE_SIZE: usize = 32;
const EVENT_KIND: &[u8] = b"CARD_OPTIONS";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UnifiedCardOption {
    pub user_card_id: AuthorizationId,
    pub tenant_id: AuthorizationId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UnifiedCardOptions {
    pub cards: Vec<UnifiedCardOption>,
    pub next_after_user_card_id: Option<AuthorizationId>,
}

struct CardOptionsAudit {
    operation: AuthorizationId,
    user: AuthorizationId,
    identity: AuthorizationId,
    identity_generation: NonZeroU64,
    credential: AuthorizationId,
    credential_generation: NonZeroU64,
    input: Vec<u8>,
    input_digest: [u8; 32],
    output: Vec<u8>,
    output_digest: [u8; 32],
    observed_at: i64,
}

struct CardOptionsSnapshot {
    identity: AuthorizationId,
    identity_generation: NonZeroU64,
    cards: Vec<UnifiedCardOption>,
    valid_until: Option<i64>,
    observed_at: i64,
}

impl CardOptionsAudit {
    fn new(
        operation: AuthorizationId,
        credential: &Credential,
        identity: AuthorizationId,
        identity_generation: NonZeroU64,
        after: Option<AuthorizationId>,
        cards: &[UnifiedCardOption],
        observed_at: i64,
    ) -> Result<Self, UnifiedLoginError> {
        if cards.len() > PAGE_SIZE || observed_at <= 0 {
            return Err(UnifiedLoginError::Unknown);
        }
        let mut input = vec![1, u8::from(after.is_some())];
        if let Some(after) = after {
            input.extend_from_slice(after.as_bytes());
        }
        let mut input_hash = Sha256::new();
        input_hash.update(b"astrallight/identity/card-options/input/1\0");
        input_hash.update(operation.as_bytes());
        input_hash.update(credential.user.as_bytes());
        input_hash.update(identity.as_bytes());
        input_hash.update(identity_generation.get().to_be_bytes());
        input_hash.update(credential.id.as_bytes());
        input_hash.update(credential.generation.get().to_be_bytes());
        input_hash.update(&input);
        let input_digest: [u8; 32] = input_hash.finalize().into();

        let count = u8::try_from(cards.len()).map_err(unknown)?;
        let mut output = Vec::with_capacity(2 + cards.len() * 32);
        output.extend_from_slice(&[1, count]);
        for card in cards {
            output.extend_from_slice(card.user_card_id.as_bytes());
            output.extend_from_slice(card.tenant_id.as_bytes());
        }
        let mut output_hash = Sha256::new();
        output_hash.update(b"astrallight/identity/card-options/output/1\0");
        output_hash.update(input_digest);
        output_hash.update(&output);
        let output_digest: [u8; 32] = output_hash.finalize().into();
        Ok(Self {
            operation,
            user: credential.user,
            identity,
            identity_generation,
            credential: credential.id,
            credential_generation: credential.generation,
            input,
            input_digest,
            output,
            output_digest,
            observed_at,
        })
    }

    fn matches(&self, row: &sqlx::mysql::MySqlRow) -> Result<bool, UnifiedLoginError> {
        let event: Vec<u8> = row.try_get("event_kind").map_err(unknown)?;
        let input: Vec<u8> = row.try_get("input_bytes").map_err(unknown)?;
        let input_digest: Vec<u8> = row.try_get("input_digest").map_err(unknown)?;
        let output: Vec<u8> = row.try_get("output_bytes").map_err(unknown)?;
        let output_digest: Vec<u8> = row.try_get("output_digest").map_err(unknown)?;
        let created_at: i64 = row.try_get("created_at").map_err(unknown)?;
        Ok(event == EVENT_KIND
            && decode_id(row.try_get("user_id").map_err(unknown)?)? == self.user
            && decode_id(row.try_get("identity_card_id").map_err(unknown)?)? == self.identity
            && decode_generation(row.try_get("identity_generation").map_err(unknown)?)?
                == self.identity_generation
            && decode_id(row.try_get("credential_id").map_err(unknown)?)? == self.credential
            && decode_generation(row.try_get("credential_generation").map_err(unknown)?)?
                == self.credential_generation
            && input == self.input
            && constant_time_eq(&input_digest, &self.input_digest)
            && output == self.output
            && constant_time_eq(&output_digest, &self.output_digest)
            && created_at > 0
            && created_at <= self.observed_at)
    }
}

impl UnifiedLoginService {
    /// Authenticate a subject and return only their currently eligible card
    /// identifiers after the exact access audit is durably reread. Card
    /// discovery neither issues a session nor proves a business permission.
    pub async fn card_options(
        &self,
        operation: AuthorizationId,
        login_name: &str,
        password: String,
        after: Option<AuthorizationId>,
    ) -> Result<UnifiedCardOptions, UnifiedLoginError> {
        if operation.as_bytes() == &[0; 16]
            || after.is_some_and(|id| id.as_bytes() == &[0; 16])
            || login_name.is_empty()
            || login_name.len() > 255
            || login_name.trim() != login_name
            || password.is_empty()
            || password.len() > 1024
        {
            return Err(UnifiedLoginError::InvalidInput);
        }
        let login_name = login_name.as_bytes().to_vec();
        let started = Instant::now();
        let result = tokio::time::timeout(
            self.timeout,
            self.card_options_inner(operation, login_name, password, after),
        )
        .await
        .unwrap_or(Err(UnifiedLoginError::Unknown));
        let outcome = match &result {
            Ok(_) => "verified",
            Err(UnifiedLoginError::InvalidInput) => "invalid_input",
            Err(UnifiedLoginError::InvalidCredentials | UnifiedLoginError::MfaRequired) => {
                "rejected"
            }
            Err(UnifiedLoginError::Conflict) => "conflict",
            Err(UnifiedLoginError::Unknown) => "unknown",
        };
        metrics::counter!("astral_unified_card_options_total", "outcome" => outcome).increment(1);
        metrics::histogram!("astral_unified_card_options_seconds")
            .record(started.elapsed().as_secs_f64());
        tracing::info!(operation_id = %operation, outcome, elapsed_ms = started.elapsed().as_millis() as u64, "unified card options finished");
        result
    }

    async fn card_options_inner(
        &self,
        operation: AuthorizationId,
        login: Vec<u8>,
        password: String,
        after: Option<AuthorizationId>,
    ) -> Result<UnifiedCardOptions, UnifiedLoginError> {
        let credential = self.authenticate(&login, password).await?;
        if astral_generation::request_control().is_some() {
            return self.live_options(operation, credential, after).await;
        }
        let mut connection = self.pool.acquire().await.map_err(unknown)?;
        connection.close_on_drop();
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *connection)
            .await
            .map_err(unknown)?;
        let mut tx = connection.begin().await.map_err(unknown)?;
        let staged = self
            .stage_card_options(&mut tx, operation, &credential, after)
            .await;
        let (result, audit) = match staged {
            Ok(value) => value,
            Err(error) => {
                tx.rollback().await.map_err(unknown)?;
                return Err(error);
            }
        };
        tx.commit().await.map_err(unknown)?;
        drop(connection);
        self.verify_card_options_audit(&audit, &credential, after)
            .await?;
        Ok(result)
    }

    async fn stage_card_options(
        &self,
        tx: &mut Transaction<'_, MySql>,
        operation: AuthorizationId,
        credential: &Credential,
        after: Option<AuthorizationId>,
    ) -> Result<(UnifiedCardOptions, CardOptionsAudit), UnifiedLoginError> {
        let snapshot = self.capture_card_options(tx, credential, after).await?;
        let audit = CardOptionsAudit::new(
            operation,
            credential,
            snapshot.identity,
            snapshot.identity_generation,
            after,
            &snapshot.cards,
            snapshot.observed_at,
        )?;
        sqlx::query("INSERT INTO unified_auth_identity_security_audit (operation_id,event_kind,user_id,identity_card_id,identity_generation,credential_id,credential_generation,input_bytes,input_digest,output_bytes,output_digest,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?) ON DUPLICATE KEY UPDATE operation_id=unified_auth_identity_security_audit.operation_id")
            .bind(operation.as_bytes().as_slice()).bind(EVENT_KIND)
            .bind(audit.user.as_bytes().as_slice()).bind(audit.identity.as_bytes().as_slice())
            .bind(audit.identity_generation.get()).bind(audit.credential.as_bytes().as_slice())
            .bind(audit.credential_generation.get()).bind(&audit.input).bind(audit.input_digest.as_slice())
            .bind(&audit.output).bind(audit.output_digest.as_slice()).bind(audit.observed_at)
            .execute(&mut **tx).await.map_err(unknown)?;
        let row = read_audit(tx, operation, true).await?;
        if !audit.matches(&row)? {
            return Err(UnifiedLoginError::Conflict);
        }
        let final_time = database_time(tx).await?;
        if final_time < snapshot.observed_at
            || snapshot
                .valid_until
                .is_some_and(|until| final_time >= until)
        {
            return Err(UnifiedLoginError::Unknown);
        }
        self.authority.verify_in_tx(tx).await.map_err(unknown)?;
        let next_after_user_card_id = (snapshot.cards.len() == PAGE_SIZE)
            .then(|| snapshot.cards.last().map(|card| card.user_card_id))
            .flatten();
        Ok((
            UnifiedCardOptions {
                cards: snapshot.cards,
                next_after_user_card_id,
            },
            audit,
        ))
    }

    async fn capture_card_options(
        &self,
        tx: &mut Transaction<'_, MySql>,
        credential: &Credential,
        after: Option<AuthorizationId>,
    ) -> Result<CardOptionsSnapshot, UnifiedLoginError> {
        self.authority.verify_in_tx(tx).await.map_err(unknown)?;
        lock_authenticated_credential(tx, credential).await?;
        let now = database_time(tx).await?;
        let identity = sqlx::query("SELECT LEFT(i.identity_card_id,17) AS identity_card_id,i.generation,i.valid_until FROM memory_user u JOIN memory_identity_card i ON i.user_id=u.user_id WHERE u.user_id=? AND u.user_state='ACTIVE' AND i.identity_state='ACTIVE' AND (i.valid_from IS NULL OR i.valid_from<=?) AND (i.valid_until IS NULL OR i.valid_until>?) FOR UPDATE")
            .bind(credential.user.as_bytes().as_slice()).bind(now).bind(now)
            .fetch_optional(&mut **tx).await.map_err(unknown)?
            .ok_or(UnifiedLoginError::InvalidCredentials)?;
        let identity_id = decode_id(identity.try_get("identity_card_id").map_err(unknown)?)?;
        let identity_generation =
            decode_generation(identity.try_get("generation").map_err(unknown)?)?;
        let identity_until: Option<i64> = identity.try_get("valid_until").map_err(unknown)?;
        let base = "SELECT LEFT(c.user_card_id,17) AS user_card_id,LEFT(c.tenant_id,17) AS tenant_id,c.valid_until FROM memory_user_card c JOIN memory_tenant t ON t.tenant_id=c.tenant_id WHERE c.user_id=? AND c.status='ACTIVE' AND t.tenant_state='ACTIVE' AND (c.valid_from IS NULL OR c.valid_from<=?) AND (c.valid_until IS NULL OR c.valid_until>?)";
        let statement = if after.is_some() {
            format!("{base} AND c.user_card_id>? ORDER BY c.user_card_id LIMIT 32 FOR UPDATE")
        } else {
            format!("{base} ORDER BY c.user_card_id LIMIT 32 FOR UPDATE")
        };
        let mut query = sqlx::query(&statement)
            .bind(credential.user.as_bytes().as_slice())
            .bind(now)
            .bind(now);
        if let Some(after) = after.as_ref() {
            query = query.bind(after.as_bytes().as_slice());
        }
        let rows = query.fetch_all(&mut **tx).await.map_err(unknown)?;
        if rows.len() > PAGE_SIZE {
            return Err(UnifiedLoginError::Unknown);
        }
        let mut cards = Vec::with_capacity(rows.len());
        let mut valid_until = identity_until;
        for row in rows {
            let card = UnifiedCardOption {
                user_card_id: decode_id(row.try_get("user_card_id").map_err(unknown)?)?,
                tenant_id: decode_id(row.try_get("tenant_id").map_err(unknown)?)?,
            };
            if after.is_some_and(|after| card.user_card_id <= after)
                || cards.last().is_some_and(|previous: &UnifiedCardOption| {
                    card.user_card_id <= previous.user_card_id
                })
            {
                return Err(UnifiedLoginError::Unknown);
            }
            if let Some(until) = row
                .try_get::<Option<i64>, _>("valid_until")
                .map_err(unknown)?
            {
                valid_until = Some(valid_until.map_or(until, |current| current.min(until)));
            }
            cards.push(card);
        }
        let later = database_time(tx).await?;
        if later < now || valid_until.is_some_and(|until| later >= until) {
            return Err(UnifiedLoginError::Unknown);
        }
        self.authority.verify_in_tx(tx).await.map_err(unknown)?;
        Ok(CardOptionsSnapshot {
            identity: identity_id,
            identity_generation,
            cards,
            valid_until,
            observed_at: later,
        })
    }

    async fn verify_card_options_audit(
        &self,
        audit: &CardOptionsAudit,
        credential: &Credential,
        after: Option<AuthorizationId>,
    ) -> Result<(), UnifiedLoginError> {
        let mut connection = self.pool.acquire().await.map_err(unknown)?;
        connection.close_on_drop();
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *connection)
            .await
            .map_err(unknown)?;
        let mut tx = connection.begin().await.map_err(unknown)?;
        let snapshot = self
            .capture_card_options(&mut tx, credential, after)
            .await
            .map_err(|_| UnifiedLoginError::Unknown)?;
        let rechecked = CardOptionsAudit::new(
            audit.operation,
            credential,
            snapshot.identity,
            snapshot.identity_generation,
            after,
            &snapshot.cards,
            snapshot.observed_at,
        )?;
        if rechecked.input != audit.input
            || !constant_time_eq(&rechecked.input_digest, &audit.input_digest)
            || rechecked.output != audit.output
            || !constant_time_eq(&rechecked.output_digest, &audit.output_digest)
        {
            return Err(UnifiedLoginError::Unknown);
        }
        let row = read_audit(&mut tx, audit.operation, false).await?;
        if !audit.matches(&row)? || !rechecked.matches(&row)? {
            return Err(UnifiedLoginError::Unknown);
        }
        let final_time = database_time(&mut tx).await?;
        if final_time < snapshot.observed_at
            || snapshot
                .valid_until
                .is_some_and(|until| final_time >= until)
        {
            return Err(UnifiedLoginError::Unknown);
        }
        self.authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(unknown)?;
        tx.rollback().await.map_err(unknown)
    }
}

async fn read_audit(
    tx: &mut Transaction<'_, MySql>,
    operation: AuthorizationId,
    lock: bool,
) -> Result<sqlx::mysql::MySqlRow, UnifiedLoginError> {
    let suffix = if lock { " FOR UPDATE" } else { "" };
    let sql = format!(
        "SELECT LEFT(event_kind,33) AS event_kind,LEFT(user_id,17) AS user_id,LEFT(identity_card_id,17) AS identity_card_id,identity_generation,LEFT(credential_id,17) AS credential_id,credential_generation,LEFT(input_bytes,257) AS input_bytes,LEFT(input_digest,33) AS input_digest,LEFT(output_bytes,16385) AS output_bytes,LEFT(output_digest,33) AS output_digest,created_at FROM unified_auth_identity_security_audit WHERE operation_id=?{suffix}"
    );
    sqlx::query(&sql)
        .bind(operation.as_bytes().as_slice())
        .fetch_optional(&mut **tx)
        .await
        .map_err(unknown)?
        .ok_or(UnifiedLoginError::Unknown)
}
