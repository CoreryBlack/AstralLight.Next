//! Order a Cut against the last synchronous operation on an actual sink.
//! Counts cover only a nonblocking write, never connection lifetime, queue
//! residence, a future or the time it takes to receive a broker response.
use super::LocalFenceError;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use std::time::{Duration, Instant};

const CUT: usize = 1usize << (usize::BITS / 2);
const IN_FLIGHT: usize = CUT - 1;

#[derive(Default)]
pub struct TerminalGate(AtomicUsize);

pub struct TerminalWrite(Arc<TerminalGate>);
pub(super) struct Cut<'a>(&'a TerminalGate);

impl TerminalGate {
    // A terminal must recheck all its dependencies *after* entering.
    pub fn enter(self: &Arc<Self>) -> Option<TerminalWrite> {
        self.0
            .try_update(Ordering::AcqRel, Ordering::Acquire, |v| {
                (v < IN_FLIGHT).then(|| v + 1)
            })
            .ok()?;
        Some(TerminalWrite(self.clone()))
    }

    // Other cuts can progress concurrently. Until the last Cut drops no
    // terminal can pass its final check and start a new kernel submission.
    pub(super) fn cut(&self) -> Result<Cut<'_>, LocalFenceError> {
        self.0
            .try_update(Ordering::AcqRel, Ordering::Acquire, |v| v.checked_add(CUT))
            .map_err(|_| LocalFenceError::Capacity)?;
        let guard = Cut(self);
        let start = Instant::now();
        while self.0.load(Ordering::Acquire) & IN_FLIGHT != 0 {
            if start.elapsed() >= Duration::from_millis(10) {
                return Err(LocalFenceError::Unavailable);
            }
            std::thread::yield_now();
        }
        Ok(guard)
    }
}

impl Drop for TerminalWrite {
    fn drop(&mut self) {
        self.0 .0.fetch_sub(1, Ordering::Release);
    }
}
impl Drop for Cut<'_> {
    fn drop(&mut self) {
        self.0 .0.fetch_sub(CUT, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn overlapping_cuts_deny_new_writes_until_the_last_exit() {
        let gate = Arc::new(TerminalGate::default());
        let first = gate.cut().unwrap();
        let second = gate.cut().unwrap();
        assert!(gate.enter().is_none());
        drop(first);
        assert!(gate.enter().is_none());
        drop(second);
        assert!(gate.enter().is_some());
    }
    #[test]
    fn unclosed_effect_never_produces_a_successful_cut() {
        let gate = Arc::new(TerminalGate::default());
        let write = gate.enter().unwrap();
        assert!(matches!(gate.cut(), Err(LocalFenceError::Unavailable)));
        drop(write);
        assert!(gate.cut().is_ok());
    }
}
