//! A commit slot is request-owned up to dispatch. After dispatch the fence
//! owns the observation, even if the request, connection or task disappears.
use super::{sdk_locked_policy::SdkCommitDeadline, UnifiedBootstrapSelfAuthority as Authority};
use astral_db::unified_sdk_business_operation::UnifiedSdkOriginalBusinessOperation as Operation;
use astral_generation::{recovery::Effect, Control, Error, Fingerprint};
use policy_engine::unified_request_fence::LocalFenceObservation;
use sha2::{Digest, Sha256};
use std::sync::Arc;

fn identity(op: &Operation) -> Fingerprint {
    astral_generation::recovery::Dispatch::effect_key(op.operation_digest(), op.request_digest())
}
fn dependencies(o: &LocalFenceObservation) -> Result<Fingerprint, Error> {
    Ok(Sha256::digest(serde_json::to_vec(o.dependencies()).map_err(|_| Error::Invalid)?).into())
}
pub(super) struct Commit {
    control: Arc<Control>,
    key: Fingerprint,
    seq: u64,
    observation: LocalFenceObservation,
    dispatched: bool,
    operation_slot: astral_generation::Object,
    pool: sqlx::MySqlPool,
    writer: astral_db::UnifiedDatabaseAuthority,
    staged: astral_db::unified_sdk_business_operation::UnifiedSdkBusinessOperation,
}
impl Commit {
    pub(super) async fn prepare(
        a: &Authority,
        staged: &astral_db::unified_sdk_business_operation::UnifiedSdkBusinessOperation,
        d: &SdkCommitDeadline,
    ) -> Result<Option<Self>, Error> {
        let Some(stage) = a.replica_stage.get() else {
            #[cfg(feature = "test-support")]
            if !a.distributed_governance_required {
                return Ok(None);
            }
            return Err(Error::Isolated);
        };
        let control = stage.control.clone();
        let observation = d.observation().ok_or(Error::Invalid)?.clone();
        let op = staged.original();
        let writer = a.sdk_database().fingerprint();
        let operation_slot =
            astral_generation::recovery::Dispatch::slot(&writer, op.app_id(), op.operation_id());
        let book = control.admitted()?;
        book.check_effect(observation.dependencies())?;
        book.check_unreconciled(operation_slot)?;
        let key = identity(&op);
        let seq = control
            .owner()
            .fence()
            .admit_effect(&observation, key)
            .map_err(|_| Error::Pending)?;
        let slot = Self {
            control,
            key,
            seq,
            observation,
            dispatched: false,
            operation_slot,
            pool: a.sdk_pool().clone(),
            writer: a.sdk_database().clone(),
            staged: staged.clone(),
        };
        let dispatch = astral_generation::recovery::Dispatch {
            app: op.app_id().to_owned(),
            operation: op.operation_id().to_owned(),
            actor: op.actor(),
            operation_digest: *op.operation_digest(),
            request_digest: *op.request_digest(),
            result_digest: *staged.result_digest(),
            writer,
        };
        slot.control
            .record_effect(
                key,
                seq,
                dependencies(&slot.observation)?,
                Effect::Intent(Box::new(dispatch)),
            )
            .await?;
        Ok(Some(slot))
    }
    pub(super) fn dispatch(&mut self) -> Result<(), Error> {
        let book = self.control.admitted()?;
        book.check_effect(self.observation.dependencies())?;
        book.check_unreconciled(self.operation_slot)?;
        self.control
            .owner()
            .fence()
            .recheck(&self.observation)
            .map_err(|_| Error::Pending)?;
        self.dispatched = true;
        Ok(())
    }
}
impl Drop for Commit {
    fn drop(&mut self) {
        if self
            .control
            .owner()
            .fence()
            .pending_effect(self.key)
            .is_none()
        {
            return;
        }
        let (control, key, seq, dispatched) =
            (self.control.clone(), self.key, self.seq, self.dispatched);
        let (pool, writer, operation) =
            (self.pool.clone(), self.writer.clone(), self.staged.clone());
        // Never replay a write. Only reconcile an already staged key. Keep
        // the exact scopes blocked on outage, timeout or writer mismatch.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                for delay in [0,250,1000,4000,12000] {
                    tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                    let fence=control.owner().fence();
                    let Some((current,obs))=fence.pending_effect(key) else{return};
                    if current!=seq{return}
                    let committed=if dispatched {
                        let Ok(ledger)=astral_db::unified_sdk_business_operation::UnifiedSdkBusinessOperationStore::open(&pool,&writer,std::time::Duration::from_secs(4)).await else{continue};
                        let Ok(result)=ledger.resolve_dispatched(&operation).await else{continue};
                        result
                    }else{false};
                    let Ok(digest)=dependencies(&obs) else{return};
                    if control.record_effect(key,seq,digest,Effect::Outcome(committed)).await.is_ok()&&fence.settle_effect(key,seq,committed).is_ok(){return}
                }
                tracing::error!("SDK effect still unresolved after readback budget");
            });
        }
    }
}
pub(super) async fn confirm(a: &Authority, op: &Operation) -> Result<(), Error> {
    let Some(stage) = a.replica_stage.get() else {
        return Ok(());
    };
    let control = &stage.control;
    let fence = control.owner().fence();
    let key = identity(op);
    if let Some((sequence, o)) = fence.pending_effect(key) {
        control
            .record_effect(key, sequence, dependencies(&o)?, Effect::Outcome(true))
            .await?;
        fence
            .settle_effect(key, sequence, true)
            .map_err(|_| Error::Pending)?;
    }
    Ok(())
}

/// Internal incident response. No bearer, original payload or write executor
/// is accepted. The statement is evidence about one dispatch only.
pub async fn reconcile_sdk_dispatch(
    control: &Control,
    ledger: &astral_db::unified_sdk_business_operation::UnifiedSdkBusinessOperationStore<'_>,
    id: &str,
    wire: &[u8],
) -> Result<astral_generation::recovery::Settlement, Error> {
    control
        .reconcile_dispatch(id, wire, |binding| async move {
            if ledger.writer_fingerprint() != binding.writer {
                return Err(Error::Conflict);
            }
            let op = astral_db::unified_sdk_business_operation::UnifiedSdkBusinessOperation::new(
                binding.app,
                binding.operation,
                binding.actor,
                binding.operation_digest,
                binding.request_digest,
                binding.result_digest,
            )
            .map_err(|_| Error::Invalid)?;
            ledger
                .resolve_dispatched(&op)
                .await
                .map_err(|_| Error::Unknown)
        })
        .await
}
