//! Finite protocol model for v0.2 §12.3. One predecessor, two candidate
//! writers, one possible late join, one local execution and one reply loss.
//! Breadth first search keeps the first (shortest) trace of each exact state.
//! This model deliberately does not assume delivery order, time or fairness.
//! The separate Book tests run the real transition functions and storage.
use std::collections::{HashSet, VecDeque};

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Removed {
    Nothing,
    Slot,
    Admission,
    ReviewEpoch,
    Terminal,
    Reconcile,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Event {
    Review,
    NewDraft,
    DecideA,
    DecideB,
    Join,
    Freeze,
    Drain,
    Queue,
    Accept,
    LoseReply,
    Query,
    Retry,
}
use Event::*;
const EVENTS: [Event; 12] = [
    Review, NewDraft, DecideA, DecideB, Join, Freeze, Drain, Queue, Accept, LoseReply, Query, Retry,
];

#[derive(Debug, PartialEq, Eq, Default, Clone, Copy, Hash)]
struct State {
    // One independent new draft can invalidate a displayed candidate set.
    draft: bool,
    reviewed: Option<bool>,
    decisions: u8,
    stale_decision: bool,
    // The incumbent always participates. The joining instance either
    // enters before OPEN or inherits the cut before serving.
    joined: bool,
    snapshot: Option<bool>,
    drained: bool,
    old_join: bool,
    queued: bool,
    accepted: u8,
    accepted_after_cut: bool,
    unknown: bool,
    reconciled: bool,
}

impl State {
    fn step(mut self, event: Event, skip: Removed) -> Option<Self> {
        match event {
            Review if self.decisions == 0 => self.reviewed = Some(self.draft),
            NewDraft if self.decisions == 0 => self.draft = true,
            DecideA | DecideB if self.reviewed.is_some() && self.drained => {
                let bit = if event == DecideA { 1 } else { 2 };
                if self.decisions != 0 && skip != Removed::Slot {
                    return None;
                }
                let stale = self.reviewed != Some(self.draft);
                if stale && skip != Removed::ReviewEpoch {
                    return None;
                }
                self.stale_decision = stale;
                self.decisions |= bit;
            }
            Join if !self.joined => {
                self.joined = true;
                self.old_join = self.snapshot.is_some() && skip == Removed::Admission;
            }
            Freeze if self.snapshot.is_none() => self.snapshot = Some(self.joined),
            Drain if self.snapshot.is_some() => self.drained = true,
            Queue if self.snapshot.is_none() && !self.queued && self.accepted == 0 => {
                self.queued = true
            }
            Accept if self.queued => {
                self.queued = false;
                if self.snapshot.is_none() || skip == Removed::Terminal {
                    self.accepted += 1;
                    self.accepted_after_cut = self.snapshot.is_some();
                }
            }
            LoseReply if self.accepted == 1 && !self.reconciled => self.unknown = true,
            Query if self.unknown => {
                self.unknown = false;
                self.reconciled = true;
            }
            Retry if self.unknown && skip == Removed::Reconcile => self.accepted += 1,
            _ => return None,
        }
        Some(self)
    }
    fn violated(self) -> Removed {
        if self.decisions == 3 {
            Removed::Slot
        } else if self.drained && self.old_join {
            Removed::Admission
        } else if self.stale_decision {
            Removed::ReviewEpoch
        } else if self.accepted_after_cut {
            Removed::Terminal
        } else if self.accepted > 1 {
            Removed::Reconcile
        } else {
            Removed::Nothing
        }
    }
}

fn search(skip: Removed) -> (usize, usize, Option<(Removed, Vec<Event>)>) {
    let s = State::default();
    let mut seen = HashSet::from([s]);
    let mut queue = VecDeque::from([(s, Vec::new())]);
    let mut edges = 0;
    while let Some((state, path)) = queue.pop_front() {
        let violation = state.violated();
        if violation != Removed::Nothing {
            return (seen.len(), edges, Some((violation, path)));
        }
        for action in EVENTS {
            let Some(next) = state.step(action, skip) else {
                continue;
            };
            edges += 1;
            if seen.insert(next) {
                let mut trace = path.clone();
                trace.push(action);
                queue.push_back((next, trace));
            }
        }
    }
    (seen.len(), edges, None)
}

#[test]
fn finite_interleavings_and_independent_negative_controls() {
    for removed in [
        Removed::Nothing,
        Removed::Slot,
        Removed::Admission,
        Removed::ReviewEpoch,
        Removed::Terminal,
        Removed::Reconcile,
    ] {
        let (states, edges, trace) = search(removed);
        eprintln!("removed={removed:?} visited={states} enabled_edges={edges} shortest={trace:?}");
        assert_eq!(
            trace.as_ref().map(|(reason, _)| *reason),
            (removed != Removed::Nothing).then_some(removed)
        );
    }
}
