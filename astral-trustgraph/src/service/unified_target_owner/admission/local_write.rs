//! Bind an admitted SDK write to bytes and facts observed by its local owner.

use astral_sdk_contracts::{UnifiedWriteContext, UnifiedWriteVerification};

use super::{
    now_ms, UnifiedSdkAdmissionError as Error, UnifiedSdkAdmittedWrite, UnifiedSdkMappedAdmission,
};

/// Immutable borrowed inputs of one candidate. This is not a policy decision,
/// target lock or commit permit. The trusted host must obtain the context from
/// its actual request/session and its facts while holding the owner lock.
pub struct UnifiedSdkLocalWrite<'a> {
    pub(super) admission: &'a UnifiedSdkMappedAdmission,
    write: &'a UnifiedSdkAdmittedWrite,
    context: UnifiedWriteContext<'a>,
    body: &'a [u8],
    metadata: &'a [u8],
}

impl UnifiedSdkLocalWrite<'_> {
    pub fn write(&self) -> &UnifiedSdkAdmittedWrite {
        self.write
    }

    pub fn context(&self) -> &UnifiedWriteContext<'_> {
        &self.context
    }

    pub fn body(&self) -> &[u8] {
        self.body
    }

    pub fn metadata(&self) -> &[u8] {
        self.metadata
    }

    /// Recheck actual bytes, registration, request and the original local
    /// deadline. A durable replay check and all owner locks remain separate.
    pub fn recheck(&self) -> Result<(), Error> {
        let request = &self.write.request;
        if request.instance_id != self.admission.inner.instance_id
            || request.replay_receipt.remaining().is_none()
            || !request.is_current()
        {
            return Err(Error::Unavailable);
        }
        let config = &self.admission.inner.owner.config;
        self.write
            .bundle
            .verify_actual(UnifiedWriteVerification {
                key: &config.app_key,
                key_id: &config.app_key_id,
                manifest: &config.manifest,
                context: &self.context,
                body: self.body,
                metadata: self.metadata,
                now_ms: now_ms().ok_or(Error::Unavailable)?,
            })
            .map_err(|_| Error::Invalid)
    }
}

impl UnifiedSdkMappedAdmission {
    /// The host must pass the actual incoming bytes and a locally authenticated
    /// context whose facts are protected by its real transaction/owner lock.
    /// No DB transaction, network call, policy evaluation or mutation occurs.
    pub fn verify_local_write<'a>(
        &'a self,
        write: &'a UnifiedSdkAdmittedWrite,
        context: UnifiedWriteContext<'a>,
        body: &'a [u8],
        metadata: &'a [u8],
    ) -> Result<UnifiedSdkLocalWrite<'a>, Error> {
        let local = UnifiedSdkLocalWrite {
            admission: self,
            write,
            context,
            body,
            metadata,
        };
        local.recheck()?;
        Ok(local)
    }
}
