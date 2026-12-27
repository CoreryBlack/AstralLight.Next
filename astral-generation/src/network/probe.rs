//! A trace uses a single node's monotonic clock. A dropped future emits an
//! unfinished span, including cancellation by the outer Raft deadline.
use std::time::Instant;
use uuid::Uuid;

pub(super) struct Span {
    start: Option<Instant>,
    local: u64,
    stage: &'static str,
    nonce: Option<Uuid>,
    bytes: usize,
}

impl Span {
    pub fn new(local: u64, stage: &'static str, nonce: Option<Uuid>) -> Self {
        Self {
            start: tracing::enabled!(target:"astral::generation_transport",tracing::Level::DEBUG)
                .then(Instant::now),
            local,
            stage,
            nonce,
            bytes: 0,
        }
    }

    pub fn mark(&mut self, nonce: Uuid, bytes: usize, stage: &'static str) {
        self.nonce = Some(nonce);
        self.bytes = bytes;
        self.close(true);
        self.stage = stage;
        if self.start.is_some() {
            self.start = Some(Instant::now());
        }
    }

    pub fn finish(mut self, completed: bool) {
        self.close(completed);
        self.start = None;
    }

    fn close(&self, completed: bool) {
        if let Some(start) = self.start {
            let elapsed_ns = start.elapsed().as_nanos().min(u64::MAX as u128) as u64;
            tracing::debug!(target:"astral::generation_transport",local=self.local,nonce=?self.nonce,
                stage=self.stage,bytes=self.bytes,elapsed_ns,completed,"transport timing");
        }
    }
}

impl Drop for Span {
    fn drop(&mut self) {
        self.close(false);
    }
}
