//! Opt-in duration records. A phase uses only one process's monotonic clock.
//! An early return, cancelled future or unknown outcome is never counted as
//! successful latency. No payloads, session data or SQL text are captured.
use crate::Id;
use std::time::Instant;

#[must_use]
pub struct Phase {
    start: Option<Instant>,
    name: &'static str,
    operation: Id,
}
impl Phase {
    /// Carry a local cut across registration, WAL and fanout. This timer
    /// records an unfinished operation if the hold cannot be resolved.
    pub fn since(name: &'static str, operation: Id, start: Instant) -> Self {
        Self {
            start: tracing::enabled!(target:"astral::generation_phase",tracing::Level::DEBUG)
                .then_some(start),
            name,
            operation,
        }
    }
    pub fn start(name: &'static str, operation: Id) -> Self {
        Self {
            start: tracing::enabled!(target:"astral::generation_phase",tracing::Level::DEBUG)
                .then(Instant::now),
            name,
            operation,
        }
    }
    pub fn finish(mut self) {
        self.emit(true)
    }
    fn emit(&mut self, completed: bool) {
        let Some(start) = self.start.take() else {
            return;
        };
        let elapsed_ns = start.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        tracing::debug!(target:"astral::generation_phase",phase=self.name,operation=%self.operation,
            elapsed_ns,completed,"generation timing");
    }
}
impl Drop for Phase {
    fn drop(&mut self) {
        self.emit(false)
    }
}
