//! A login attempt consumes the user's factor in the issuance transaction.
//! There is no credential-local retry budget or transferable success token.
use super::{
    constant_time_eq, database_time, unknown, AuthorizationId, Credential, Digest, MySql, Row,
    Sha256, Transaction, UnifiedLoginError as Error,
};

pub(super) struct Proof {
    generation: u64,
    outcome: &'static str,
    now: i64,
}

impl Proof {
    pub(super) async fn record(
        self,
        tx: &mut Transaction<'_, MySql>,
        operation: AuthorizationId,
        credential: &Credential,
        family: Option<AuthorizationId>,
    ) -> Result<(), Error> {
        sqlx::query("INSERT INTO unified_auth_mfa_attempt(operation_id,user_id,credential_id,credential_generation,factor_generation,family_id,outcome,attempted_at) VALUES (?,?,?,?,?,?,?,?)")
        .bind(operation.as_bytes().as_slice()).bind(credential.user.as_bytes().as_slice())
        .bind(credential.id.as_bytes().as_slice()).bind(credential.generation.get()).bind(self.generation)
        .bind(family.map(|v|v.as_bytes().to_vec())).bind(self.outcome).bind(self.now)
        .execute(&mut **tx).await.map_err(unknown)?;
        Ok(())
    }
}

pub(super) async fn verify(
    tx: &mut Transaction<'_, MySql>,
    operation: AuthorizationId,
    credential: &Credential,
    code: &str,
) -> Result<Option<Proof>, Error> {
    let proof = consume(tx, credential.user, code).await?;
    if proof.outcome == "DENIED" {
        proof.record(tx, operation, credential, None).await?;
        return Ok(None);
    }
    Ok(Some(proof))
}

pub(crate) async fn verify_self_factor(
    tx: &mut Transaction<'_, MySql>,
    user: AuthorizationId,
    code: &str,
) -> Result<bool, Error> {
    Ok(consume(tx, user, code).await?.outcome != "DENIED")
}

async fn consume(
    tx: &mut Transaction<'_, MySql>,
    user: AuthorizationId,
    code: &str,
) -> Result<Proof, Error> {
    let user = user.as_bytes().as_slice();
    let row=sqlx::query("SELECT generation,encrypted_secret,last_counter,recovery_hashes,failures,locked_until FROM unified_auth_user_mfa WHERE user_id=? FOR UPDATE")
        .bind(user).fetch_optional(&mut **tx).await.map_err(unknown)?.ok_or(Error::MfaRequired)?;
    let now = database_time(tx).await?;
    let generation: u64 = row.try_get("generation").map_err(unknown)?;
    let locked: Option<i64> = row.try_get("locked_until").map_err(unknown)?;
    let mut proof = Proof {
        generation,
        outcome: "DENIED",
        now,
    };
    if locked.is_none_or(|end| end <= now) {
        let mut last: Option<i64> = row.try_get("last_counter").map_err(unknown)?;
        let sqlx::types::Json(mut hashes): sqlx::types::Json<Vec<String>> =
            row.try_get("recovery_hashes").map_err(unknown)?;
        if code.len() == 32 && code.bytes().all(|b| b.is_ascii_hexdigit()) {
            let hash = format!("{:x}", Sha256::digest(code.as_bytes()));
            let before = hashes.len();
            hashes.retain(|v| !constant_time_eq(v.as_bytes(), hash.as_bytes()));
            if hashes.len() < before {
                proof.outcome = "RECOVERY";
            }
        } else if code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit()) {
            if let Some(secret) = row
                .try_get::<Option<Vec<u8>>, _>("encrypted_secret")
                .map_err(unknown)?
            {
                if let Some(counter) =
                    crate::srv::mfa::encrypted_totp_counter(&secret, code, last).map_err(unknown)?
                {
                    proof.outcome = "TOTP";
                    last = Some(counter);
                }
            }
        }
        if proof.outcome != "DENIED" {
            sqlx::query("UPDATE unified_auth_user_mfa SET failures=0,locked_until=NULL,last_counter=?,recovery_hashes=? WHERE user_id=?")
            .bind(last).bind(sqlx::types::Json(hashes)).bind(user).execute(&mut **tx).await.map_err(unknown)?;
            return Ok(proof);
        }
        let failures = if locked.is_some() {
            1
        } else {
            row.try_get::<u32, _>("failures")
                .map_err(unknown)?
                .saturating_add(1)
        };
        sqlx::query("UPDATE unified_auth_user_mfa SET failures=?,locked_until=? WHERE user_id=?")
            .bind(failures)
            .bind((failures >= 5).then_some(now + 900))
            .bind(user)
            .execute(&mut **tx)
            .await
            .map_err(unknown)?;
    }
    Ok(proof)
}
