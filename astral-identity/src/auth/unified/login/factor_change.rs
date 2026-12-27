//! Apply only under an all-members family barrier, in the source transaction.
use super::{
    claim_session_writer_in_tx, session_fence_source::RefreshFencedSourceError as Error, unknown,
    verify_session_writer_in_tx, AuthorizationId, Instant, MySql, Row, SessionOperationClaim,
    SessionOperationWriter, Transaction, UnifiedLoginError, UnifiedLoginService,
};
use crate::unified_identity_authority::UnifiedIdentityAuthority;
use astral_common::unified_gateway::BoundUnifiedRequest;
use astral_types::unified_authorization::SessionFenceMaterial;
use sha2::{Digest, Sha256};
use std::sync::Arc;

pub(crate) struct FactorChange {
    pub(crate) user: AuthorizationId,
    pub(crate) operation: AuthorizationId,
    pub(crate) session: AuthorizationId,
    pub(crate) enrollment: Option<AuthorizationId>,
    pub(crate) action: &'static str,
    pub(crate) counter: Option<i64>,
    pub(crate) bound: BoundUnifiedRequest,
    pub(crate) owner: Arc<UnifiedIdentityAuthority>,
}

impl UnifiedLoginService {
    pub(crate) async fn reauthenticate(
        &self,
        login: &str,
        password: String,
        session: AuthorizationId,
        user: AuthorizationId,
    ) -> Result<(), UnifiedLoginError> {
        if login.is_empty() || login.len() > 255 || password.is_empty() || password.len() > 1024 {
            return Err(UnifiedLoginError::InvalidInput);
        }
        let credential = self
            .authenticate_password(login.as_bytes(), password)
            .await?;
        if credential.user != user {
            return Err(UnifiedLoginError::InvalidCredentials);
        }
        let count:i64=sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_session WHERE session_id=? AND user_id=? AND credential_id=? AND credential_generation=? AND session_state='ACTIVE'")
            .bind(session.as_bytes().as_slice()).bind(user.as_bytes().as_slice()).bind(credential.id.as_bytes().as_slice()).bind(credential.generation.get()).fetch_one(&self.pool).await.map_err(unknown)?;
        if count != 1 {
            return Err(UnifiedLoginError::InvalidCredentials);
        }
        Ok(())
    }
}

impl FactorChange {
    pub(super) fn current(&self) -> bool {
        self.bound
            .gateway()
            .local_transport_deadline()
            .is_some_and(|d| Instant::now() < d)
    }
    pub(crate) fn digest(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"astral/user-factor-change/1");
        hash.update(self.operation.as_bytes());
        hash.update(self.user.as_bytes());
        hash.update(self.session.as_bytes());
        hash.update(self.action);
        if let Some(id) = self.enrollment {
            hash.update(id.as_bytes());
        }
        hash.finalize().into()
    }
    fn kind(&self) -> Result<&'static str, Error> {
        match self.action {
            "disable" => Ok("MFA_DISABLE"),
            "enable" => Ok("MFA_ENABLE"),
            "regenerate" => Ok("MFA_REGENERATE"),
            _ => Err(Error::Conflict),
        }
    }
    pub(super) async fn lock_credentials(
        &self,
        tx: &mut Transaction<'_, MySql>,
        plan: &SessionFenceMaterial,
    ) -> Result<(), Error> {
        if !self.current()
            || self.user != plan.user_id()
            || self.operation != plan.operation_id()
            || self.session != plan.session_id()
            || self.bound.identity().user_card_id != plan.previous_user_card_id()
        {
            return Err(Error::Conflict);
        }
        let credentials:Vec<Vec<u8>>=sqlx::query_scalar("SELECT credential_id FROM unified_auth_credential WHERE user_id=? ORDER BY credential_id LIMIT 1025 FOR UPDATE")
            .bind(self.user.as_bytes().as_slice()).fetch_all(&mut **tx).await.map_err(|_|Error::Unknown)?;
        if credentials.is_empty() || credentials.len() > 1024 {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    pub(super) async fn stage(
        &self,
        service: &UnifiedLoginService,
        tx: &mut Transaction<'_, MySql>,
        plan: &SessionFenceMaterial,
    ) -> Result<(), Error> {
        let user = self.user.as_bytes().as_slice();
        let op = self.operation.as_bytes().as_slice();
        if claim_session_writer_in_tx(
            tx,
            &service.authority,
            self.operation,
            self.user,
            SessionOperationWriter::FactorChange,
        )
        .await
        .map_err(|_| Error::Unknown)?
            != SessionOperationClaim::New
        {
            return Err(Error::Conflict);
        }
        let guard = self
            .owner
            .recheck_security(tx, &self.bound, self.operation)
            .await
            .map_err(|_| Error::Conflict)?;
        let enable = self.action != "disable";
        if enable {
            let enrollment = self.enrollment.ok_or(Error::Conflict)?;
            let row=sqlx::query("SELECT encrypted_secret,recovery_hashes FROM unified_auth_mfa_enrollment WHERE user_id=? AND session_id=? AND operation_id=? AND action_code=? AND expires_at>UNIX_TIMESTAMP() FOR UPDATE")
                .bind(user).bind(self.session.as_bytes().as_slice()).bind(enrollment.as_bytes().as_slice()).bind(self.action).fetch_one(&mut **tx).await.map_err(|_|Error::Conflict)?;
            let hashes: sqlx::types::Json<Vec<String>> =
                row.try_get("recovery_hashes").map_err(|_| Error::Unknown)?;
            if self.action == "regenerate" {
                let updated=sqlx::query("UPDATE unified_auth_user_mfa SET generation=generation+1,recovery_hashes=? WHERE user_id=?")
                    .bind(hashes).bind(user).execute(&mut **tx).await.map_err(|_|Error::Unknown)?;
                if updated.rows_affected() != 1 {
                    return Err(Error::Conflict);
                }
            } else {
                let secret: Option<Vec<u8>> = row
                    .try_get("encrypted_secret")
                    .map_err(|_| Error::Unknown)?;
                if secret.is_some() != self.counter.is_some() {
                    return Err(Error::Conflict);
                }
                sqlx::query("INSERT INTO unified_auth_user_mfa(user_id,generation,encrypted_secret,last_counter,recovery_hashes) VALUES (?,1,?,?,?) AS incoming ON DUPLICATE KEY UPDATE generation=unified_auth_user_mfa.generation+1,encrypted_secret=incoming.encrypted_secret,last_counter=incoming.last_counter,recovery_hashes=incoming.recovery_hashes,failures=0,locked_until=NULL")
                    .bind(user).bind(secret).bind(self.counter).bind(hashes).execute(&mut **tx).await.map_err(|_|Error::Unknown)?;
            }
        } else if sqlx::query("DELETE FROM unified_auth_user_mfa WHERE user_id=?")
            .bind(user)
            .execute(&mut **tx)
            .await
            .map_err(|_| Error::Unknown)?
            .rows_affected()
            != 1
        {
            return Err(Error::Conflict);
        }
        sqlx::query("DELETE FROM unified_auth_mfa_enrollment WHERE user_id=?")
            .bind(user)
            .execute(&mut **tx)
            .await
            .map_err(|_| Error::Unknown)?;
        for statement in [
            "UPDATE unified_auth_access_token t JOIN unified_auth_session s ON s.session_id=t.session_id AND s.family_id=t.family_id SET t.token_state='REVOKED' WHERE s.user_id=? AND t.token_state='ACTIVE'",
            "UPDATE unified_auth_refresh_token t JOIN unified_auth_session s ON s.session_id=t.session_id AND s.family_id=t.family_id SET t.token_state='REVOKED' WHERE s.user_id=? AND t.token_state='ACTIVE'",
            "UPDATE unified_auth_session SET session_state='REVOKED' WHERE user_id=? AND session_state='ACTIVE'",
            "UPDATE unified_auth_session_family SET family_state='REVOKED' WHERE user_id=? AND family_state='ACTIVE'"
        ]{sqlx::query(statement).bind(user).execute(&mut **tx).await.map_err(|_|Error::Unknown)?;}
        sqlx::query("UPDATE unified_auth_credential SET generation=generation+1,mfa_required=? WHERE user_id=?").bind(enable).bind(user).execute(&mut **tx).await.map_err(|_|Error::Unknown)?;
        let input = self.digest();
        let output = plan.digest().map_err(|_| Error::Unknown)?;
        let changed=sqlx::query("INSERT INTO unified_auth_identity_security_audit(operation_id,event_kind,user_id,identity_card_id,identity_generation,credential_id,credential_generation,input_bytes,input_digest,output_bytes,output_digest,created_at)
            SELECT ?,?,s.user_id,s.identity_card_id,i.generation,s.credential_id,k.generation,?,?,?,?,UNIX_TIMESTAMP()
            FROM unified_auth_session s JOIN memory_identity_card i ON i.identity_card_id=s.identity_card_id AND i.user_id=s.user_id JOIN unified_auth_credential k ON k.credential_id=s.credential_id AND k.user_id=s.user_id WHERE s.session_id=? AND s.user_id=?")
            .bind(op).bind(self.kind()?).bind(input.as_slice()).bind(Sha256::digest(input).as_slice()).bind(output.as_slice()).bind(Sha256::digest(output).as_slice())
            .bind(self.session.as_bytes().as_slice()).bind(user).execute(&mut **tx).await.map_err(|_|Error::Unknown)?;
        if changed.rows_affected() != 1 || guard.remaining().is_none() {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    pub(super) async fn reconcile(&self, service: &UnifiedLoginService) -> Result<(), Error> {
        let mut tx = service.pool.begin().await.map_err(|_| Error::Unknown)?;
        verify_session_writer_in_tx(
            &mut tx,
            &service.authority,
            self.operation,
            self.user,
            SessionOperationWriter::FactorChange,
        )
        .await
        .map_err(|_| Error::Unknown)?;
        let count:i64=sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_identity_security_audit a JOIN unified_auth_sf_barrier b ON b.operation_id=a.operation_id AND b.plan_digest=a.output_bytes WHERE a.operation_id=? AND a.user_id=? AND a.event_kind=? AND a.input_bytes=? AND b.barrier_state IN ('COMMITTED','PUBLISHED','COMPLETE')")
        .bind(self.operation.as_bytes().as_slice()).bind(self.user.as_bytes().as_slice()).bind(self.kind()?).bind(self.digest().as_slice()).fetch_one(&mut *tx).await.map_err(|_|Error::Unknown)?;
        tx.rollback().await.map_err(|_| Error::Unknown)?;
        if count != 1 {
            return Err(Error::Unknown);
        }
        Ok(())
    }
}
