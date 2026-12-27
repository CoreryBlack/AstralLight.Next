//! Hints schedule work, never grant permission. Drain retries are local.
//! Expiry always uses the original lower bound on trusted time, including
//! after requalification. No per-book scan or background database lease.
use super::Id;
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

#[derive(Default)]
pub(super) struct Schedule {
    pub(super) dirty: BTreeSet<Id>,
    pub(super) draining: BTreeSet<Id>,
    deadlines: BTreeMap<Id, i64>,
    due: BTreeSet<(i64, Id)>,
}

impl Schedule {
    pub(super) fn forget(&mut self, id: Id) {
        self.dirty.remove(&id);
        self.draining.remove(&id);
        if let Some(deadline) = self.deadlines.remove(&id) {
            self.due.remove(&(deadline, id));
        }
    }
    pub(super) fn at(&mut self, id: Id, deadline: i64) {
        if let Some(old) = self.deadlines.insert(id, deadline) {
            self.due.remove(&(old, id));
        }
        self.due.insert((deadline, id));
    }
    pub(super) fn delay(&self, lower: i64) -> Option<Duration> {
        self.due
            .first()
            .map(|(at, _)| Duration::from_micros(at.saturating_sub(lower).max(0) as u64))
    }
    pub(super) fn fire(&mut self, lower: i64) {
        while let Some(&(deadline, id)) = self.due.first() {
            if deadline > lower {
                break;
            }
            self.due.pop_first();
            self.deadlines.remove(&id);
            self.dirty.insert(id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Duration, Id, Schedule};

    #[test]
    fn coalesced_drains_and_dispositions_do_not_reset_other_deadlines() {
        let mut s = Schedule::default();
        let [a, b, c] = [1, 2, 3].map(|n| Id::from_bytes([n; 16]));
        s.at(a, 100);
        s.at(b, 100);
        s.at(c, 101);
        s.at(c, 103);
        s.draining.insert(b);
        s.dirty.insert(b);
        s.forget(b);
        assert_eq!(s.delay(99), Some(Duration::from_micros(1)));
        s.fire(99);
        assert!(s.dirty.is_empty() && s.draining.is_empty());
        s.dirty.insert(a);
        s.fire(101);
        assert_eq!(s.dirty.iter().copied().collect::<Vec<_>>(), [a]);
        s.forget(a);
        assert_eq!(s.delay(102), Some(Duration::from_micros(1)));
        assert_eq!(s.delay(104), Some(Duration::ZERO));
        s.fire(104);
        assert_eq!(s.dirty.pop_first(), Some(c));
        assert!(s.due.is_empty() && s.deadlines.is_empty());
    }
}
