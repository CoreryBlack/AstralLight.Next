//! A kernel sample has a bounded holdover. Never infer wall time from a
//! heartbeat, a user timestamp or a persisted replica revision.
use arc_swap::ArcSwapOption;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub use policy_engine::trusted_time::TimeWindow;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Clone)]
pub struct Clock {
    lost: Arc<AtomicBool>,
    anchor: Arc<ArcSwapOption<TimeWindow>>,
    drift_ppm: u32,
    max_age: Duration,
}
impl Clock {
    pub fn new(drift_ppm: u32, max_age: Duration) -> Option<Self> {
        (drift_ppm > 0
            && drift_ppm <= 1000
            && max_age >= Duration::from_secs(1)
            && max_age <= Duration::from_secs(60))
        .then(|| Self {
            lost: Default::default(),
            anchor: Default::default(),
            drift_ppm,
            max_age,
        })
    }
    pub fn refresh(&self) -> Option<TimeWindow> {
        if self.lost.load(Ordering::Acquire) {
            return None;
        }
        let before = Instant::now();
        let sample = astral_clock_source::sample();
        self.observe(before, Instant::now(), sample)
    }

    fn observe(
        &self,
        before: Instant,
        after: Instant,
        sample: Option<astral_clock_source::Sample>,
    ) -> Option<TimeWindow> {
        // A known failed kernel check revokes the anchor now. The holdover
        // horizon only covers the time between observations.
        let Some(sample) = sample else {
            self.invalidate();
            return None;
        };
        let span = i128::try_from(after.duration_since(before).as_nanos()).ok()?;
        let lower_us = i64::try_from((sample.unix_nanos - sample.max_error_nanos) / 1000).ok()?;
        let upper_us =
            i64::try_from((sample.unix_nanos + sample.max_error_nanos + span + 999) / 1000).ok()?;
        let window = TimeWindow {
            lower_us,
            upper_us,
            sampled: after,
            until: before.checked_add(self.max_age)?,
        };
        self.install(window)
    }
    fn invalidate(&self) {
        self.lost.store(true, Ordering::Release);
        self.anchor.store(None);
    }
    fn install(&self, mut window: TimeWindow) -> Option<TimeWindow> {
        if self.lost.load(Ordering::Acquire) || window.until <= window.sampled {
            return None;
        }
        let previous = self.anchor.load_full();
        if let Some(ref anchor) = previous {
            // A late result must never replace a newer calibration. Losing
            // continuity, including a pause longer than holdover, is sticky.
            if window.sampled < anchor.sampled {
                return None;
            }
            let Some(old) = anchor.advance(window.sampled, self.drift_ppm) else {
                self.invalidate();
                return None;
            };
            window.lower_us = window.lower_us.max(old.lower_us);
            window.upper_us = window.upper_us.min(old.upper_us);
        }
        if window.lower_us < 0 || window.lower_us > window.upper_us {
            self.invalidate();
            return None;
        }
        let observed = self
            .anchor
            .compare_and_swap(&previous, Some(Arc::new(window)));
        if observed.as_ref().map(Arc::as_ptr) != previous.as_ref().map(Arc::as_ptr) {
            return None;
        }
        (!self.lost.load(Ordering::Acquire)).then_some(window)
    }
    /// A peer can veto a discontinuity, never extend the kernel proof or
    /// narrow a request's original uncertainty using a transport timestamp.
    pub(crate) fn compare_peer(&self, sent: TimeWindow, low: i64, high: i64) -> Option<()> {
        let received = self.now()?;
        if received.sampled < sent.sampled
            || low < 0
            || low > high
            || high < sent.lower_us
            || low > received.upper_us
        {
            self.invalidate();
            return None;
        }
        Some(())
    }
    pub fn now(&self) -> Option<TimeWindow> {
        if self.lost.load(Ordering::Acquire) {
            return None;
        }
        let anchor = self.anchor.load();
        let time = anchor.as_ref()?.advance(Instant::now(), self.drift_ppm)?;
        if !time.consistent() {
            self.lost.store(true, Ordering::Release);
            return None;
        }
        (!self.lost.load(Ordering::Acquire)).then_some(time)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lost_kernel_sample_revokes_all_clones_before_holdover_expires() {
        let clock = Clock::new(500, Duration::from_secs(30)).unwrap();
        let peer = clock.clone();
        let now = Instant::now();
        let valid = TimeWindow {
            lower_us: 1,
            upper_us: 2,
            sampled: now,
            until: now + Duration::from_secs(30),
        };
        assert!(clock.install(valid).is_some());
        assert!(clock.observe(now, now, None).is_none());
        assert!(peer.anchor.load().is_none());
        assert!(peer.install(valid).is_none());
    }

    #[test]
    fn boundaries_are_exclusive_and_expired_anchors_cannot_restart() {
        let now = Instant::now();
        let t = TimeWindow {
            lower_us: 1_999_500,
            upper_us: 2_000_100,
            sampled: now,
            until: now + Duration::from_secs(1),
        };
        assert!(t.valid(1, 3));
        assert!(!t.valid(2, 3));
        assert!(!t.valid(1, 2));
        let c = Clock::new(500, Duration::from_secs(1)).unwrap();
        let advanced = t
            .advance(now + Duration::from_millis(500), c.drift_ppm)
            .unwrap();
        assert!(advanced.upper_us - advanced.lower_us > t.upper_us - t.lower_us);
        assert_eq!(t.advance(t.until, c.drift_ppm), None);
    }

    #[test]
    fn a17_wider_samples_cannot_move_the_lower_bound_back_or_resume_a_paused_boot() {
        let now = Instant::now();
        let c = Clock::new(500, Duration::from_secs(1)).unwrap();
        let t = TimeWindow {
            lower_us: 100_000,
            upper_us: 101_000,
            sampled: now,
            until: now + Duration::from_secs(1),
        };
        assert_eq!(c.install(t), Some(t));
        let later = now + Duration::from_millis(100);
        let wider = TimeWindow {
            lower_us: 1,
            upper_us: 500_000,
            sampled: later,
            ..t
        };
        assert_eq!(c.install(wider), t.advance(later, 500));
        assert_eq!(c.install(t), None);
        let resumed = TimeWindow {
            sampled: t.until,
            until: t.until + Duration::from_secs(1),
            ..t
        };
        assert_eq!(c.install(resumed), None);
        assert_eq!(c.install(t), None);
        assert!(c.anchor.load().is_none());
    }

    #[test]
    fn a17_disjoint_peer_time_revokes_the_whole_boot_without_extending_any_deadline() {
        let c = Clock::new(500, Duration::from_secs(1)).unwrap();
        let now = Instant::now();
        let wall = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_micros(),
        )
        .unwrap();
        let t = TimeWindow {
            lower_us: wall - 1000,
            upper_us: wall + 1000,
            sampled: now,
            until: now + Duration::from_secs(1),
        };
        c.install(t).unwrap();
        c.compare_peer(t, wall, wall + 10).unwrap();
        assert_eq!(c.now().unwrap().until, t.until);
        assert_eq!(c.compare_peer(t, wall - 2000, t.lower_us - 1), None);
        assert_eq!(c.now(), None);
        assert_eq!(c.install(t), None);
    }
}
