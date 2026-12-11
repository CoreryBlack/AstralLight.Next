//! Commit one authenticated refresh PREPARE and independently reconcile it.
//!
//! The source session is not modified. This is an unwired component; complete
//! writer coverage, node drain and all later phases are still required.
use astral_db::unified_session_barrier::lock_combined_recovery_fences;
use sqlx::Connection;

use super::{
    session_fence_prepare::{
        RefreshFencePrepareAuthorities, RefreshFencePrepareError, RefreshFencePrepareRequest,
        UnifiedSessionFenceSigner,
    },
    session_fence_reconcile::{
        RefreshFencePrepareReceipt, RefreshFenceReconcileAuthorities, RefreshFenceReconcileRequest,
    },
    unknown, UnifiedLoginError, UnifiedLoginService,
};

#[derive(Clone, Copy)]
pub struct RefreshFenceCoordinatorAuthorities<'a> {
    pub recovery: RefreshFenceReconcileAuthorities<'a>,
    pub signer: &'a UnifiedSessionFenceSigner,
}

impl UnifiedLoginService {
    /// Commit once, then use a separate transaction to reread the exact plan,
    /// admission and original notice. A COMMIT error or cancellation is never
    /// interpreted as rollback; callers retain the same operation and invoke
    /// read-only reconciliation before retrying.
    pub async fn prepare_refresh_fence(
        &self,
        authorities: RefreshFenceCoordinatorAuthorities<'_>,
        request: RefreshFencePrepareRequest<'_>,
    ) -> Result<RefreshFencePrepareReceipt, RefreshFencePrepareError> {
        use RefreshFencePrepareError as Error;
        if request.operation_id.as_bytes() == &[0; 16] {
            return Err(Error::Login(UnifiedLoginError::InvalidInput));
        }
        let refresh = self
            .refresh_verifier
            .verify(request.refresh_token)
            .map_err(|_| Error::Login(UnifiedLoginError::InvalidCredentials))?;
        tokio::time::timeout(self.timeout, async {
            let mut connection = self.pool.acquire().await.map_err(unknown)?;
            connection.close_on_drop();
            sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
                .execute(&mut *connection)
                .await
                .map_err(unknown)?;
            let mut tx = connection.begin().await.map_err(unknown)?;
            let prelocked = async {
                // Lock an existing operation key before session source rows,
                // matching the existing session writers. A missing key is not
                // a reservation; full writer integration remains necessary.
                let _ = sqlx::query("SELECT operation_id FROM unified_auth_session_operation_key WHERE operation_id=? FOR UPDATE")
                    .bind(request.operation_id.as_bytes().as_slice()).fetch_optional(&mut *tx).await.map_err(unknown)?;
                self.prelock_refresh_source(&mut tx, &refresh).await
            }.await;
            if let Err(error) = prelocked {
                tx.rollback().await.map_err(unknown)?;
                return Err(Error::Login(error));
            }
            let combined = lock_combined_recovery_fences(
                &mut tx,
                &self.authority,
                authorities.recovery.membership,
                authorities.recovery.governance_fence,
                authorities.recovery.governance_admission,
                authorities.recovery.session_fence,
                self.timeout,
            )
            .await;
            let combined = match combined {
                Ok(value) => value,
                Err(_) => {
                    tx.rollback().await.map_err(unknown)?;
                    return Err(Error::Login(UnifiedLoginError::Unknown));
                }
            };
            let staged = self
                .stage_refresh_fence_prepare(
                    combined,
                    RefreshFencePrepareAuthorities {
                        verifier: authorities.recovery.session_fence,
                        signer: authorities.signer,
                    },
                    request,
                )
                .await;
            let staged = match staged {
                Ok(value) => value,
                Err(error) => {
                    tx.rollback().await.map_err(unknown)?;
                    drop(connection);
                    if error != Error::Login(UnifiedLoginError::Conflict) {
                        return Err(error);
                    }
                    // A reused operation may already have committed. Recover
                    // only its exact original token and signed context.
                    let receipt = self
                        .reconcile_refresh_fence_prepare(
                            authorities.recovery,
                            RefreshFenceReconcileRequest {
                                operation_id: request.operation_id,
                                refresh_token: request.refresh_token,
                            },
                        )
                        .await
                        .map_err(|_| Error::Login(UnifiedLoginError::Unknown))?;
                    if receipt
                        .notice()
                        .context()
                        .map_err(|_| UnifiedLoginError::Unknown)?
                        != *request.context
                    {
                        return Err(Error::Login(UnifiedLoginError::Conflict));
                    }
                    return Ok(receipt);
                }
            };
            let expected_plan = staged.signed_plan().clone();
            let expected_admission = staged.signed_admission().clone();
            let expected_message = staged.message_id();
            let expected_wire = *staged.wire_digest();
            // Even an error after dispatch can mean that COMMIT succeeded.
            let commit_result = tx.commit().await;
            drop(connection);
            let recovered = self
                .reconcile_refresh_fence_prepare(
                    authorities.recovery,
                    RefreshFenceReconcileRequest {
                        operation_id: request.operation_id,
                        refresh_token: request.refresh_token,
                    },
                )
                .await;
            let receipt = recovered.map_err(|_| Error::Login(UnifiedLoginError::Unknown))?;
            if receipt.signed_plan() != &expected_plan
                || receipt.signed_admission() != &expected_admission
                || receipt.notice().message_id() != expected_message
                || receipt.wire_digest() != &expected_wire
                || receipt
                    .notice()
                    .context()
                    .map_err(|_| UnifiedLoginError::Unknown)?
                    != *request.context
            {
                return Err(Error::Login(UnifiedLoginError::Unknown));
            }
            // Independently observed durable state resolves a lost COMMIT ACK.
            let _ = commit_result;
            Ok(receipt)
        })
        .await
        .unwrap_or(Err(Error::Login(UnifiedLoginError::Unknown)))
    }
}
