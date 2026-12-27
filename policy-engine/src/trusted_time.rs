//! The request retains a single conservative UTC interval. Its upper
//! endpoint caps every irreversible effect, including signed transaction
//! decisions and ordinary in-memory responses. Nested scopes never resample.
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TimeWindow {
    pub lower_us: i64,
    pub upper_us: i64,
    pub sampled: Instant,
    pub until: Instant,
}
impl TimeWindow {
    pub fn seconds(self) -> Option<(i64, i64)> {
        (self.lower_us >= 0 && self.lower_us <= self.upper_us && Instant::now() < self.until)
            .then_some((self.lower_us / 1_000_000, self.upper_us / 1_000_000))
    }
    pub fn valid(self, start: i64, end: i64) -> bool {
        self.seconds().is_some_and(|(l, u)| l >= start && u < end)
    }
    pub fn advance(self, now: Instant, drift_ppm: u32) -> Option<Self> {
        if now >= self.until
            || self.lower_us < 0
            || self.lower_us > self.upper_us
            || !(1..=1000).contains(&drift_ppm)
        {
            return None;
        }
        let passed = i64::try_from(now.checked_duration_since(self.sampled)?.as_micros()).ok()?;
        let drift = passed.checked_mul(drift_ppm.into())?.checked_add(999_999)? / 1_000_000 + 1;
        Some(Self {
            lower_us: self
                .lower_us
                .checked_add(passed - drift)?
                .max(self.lower_us),
            upper_us: self.upper_us.checked_add(passed.checked_add(drift)?)?,
            sampled: now,
            ..self
        })
    }
    /// Project, never refresh. Host wall time can reject an observation
    /// after suspension or a discontinuity but cannot grant extra time.
    pub fn project(self) -> Option<Self> {
        let current = self.advance(Instant::now(), 1000)?;
        current.consistent().then_some(current)
    }
    pub fn consistent(self) -> bool {
        let Ok(wall) = SystemTime::now().duration_since(UNIX_EPOCH) else {
            return false;
        };
        let Ok(us) = i64::try_from(wall.as_micros()) else {
            return false;
        };
        us >= self.lower_us.saturating_sub(5000) && us <= self.upper_us.saturating_add(5000)
    }
    pub fn now(self) -> Option<i64> {
        self.project().map(|w| w.lower_us / 1_000_000)
    }
    /// Half-open upper bound, with the maximum permitted drift and the
    /// rounding uncertainty of a microsecond projection included.
    pub fn before(self, end: i64) -> Option<Instant> {
        if self.lower_us < 0 || self.upper_us < self.lower_us || self.until <= self.sampled {
            return None;
        }
        let span = i128::from(end) * 1_000_000 - i128::from(self.upper_us) - 2;
        if span <= 0 {
            return None;
        }
        let remaining = (span * 1000 / 1001)
            .min(i128::try_from(self.until.duration_since(self.sampled).as_micros()).ok()?);
        self.sampled
            .checked_add(Duration::from_micros(u64::try_from(remaining).ok()?))
    }
    pub fn gateway_floor(self, issued_ms: i64) -> Option<Instant> {
        let floor = (issued_ms / 1000).checked_mul(1_000_000)?;
        let distance = floor.checked_sub(self.lower_us)?.max(0);
        let micros = if distance == 0 {
            0
        } else {
            // Earliest time whose conservative lower endpoint has reached
            // the gateway second, with drift rounded away from admission.
            i64::try_from(((i128::from(distance) + 1) * 1000 + 998) / 999).ok()?
        };
        let target = self
            .sampled
            .checked_add(Duration::from_micros(micros as u64))?;
        (target < self.until
            && target.saturating_duration_since(Instant::now()) < Duration::from_secs(1))
        .then_some(target)
    }
}

tokio::task_local! {static REQUEST:Option<TimeWindow>;}
/// None means no distributed owner has been bound. Some(None) means the
/// owner lost qualification. Callers must not fall back on the latter.
pub fn request_time() -> Option<Option<TimeWindow>> {
    REQUEST.try_with(|w| w.and_then(TimeWindow::project)).ok()
}
pub async fn with_request_time<F: std::future::Future>(
    time: Option<TimeWindow>,
    handler: F,
) -> F::Output {
    if REQUEST.try_with(|_| ()).is_ok() {
        return handler.await;
    }
    REQUEST.scope(time, handler).await
}
#[cfg(test)]
mod tests {
    use super::*;
    fn host() -> TimeWindow {
        let at = Instant::now();
        let epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_micros() as i64;
        TimeWindow {
            sampled: at,
            lower_us: epoch - 50_000,
            upper_us: epoch + 50_000,
            until: at + Duration::from_secs(2),
        }
    }
    #[test]
    fn a17_deadline_is_bounded_by_the_upper_tick_and_monotonic_horizon() {
        let mut interval = host();
        interval.lower_us = 9_940_000;
        interval.upper_us = 10_020_000;
        assert!(interval.before(10).is_none());
        assert!(interval.before(11).unwrap() < interval.sampled + Duration::from_millis(980));
        assert!(interval.before(i64::MAX).unwrap() <= interval.until);
        assert!(interval.advance(interval.until, 500).is_none());
        assert!(interval
            .advance(interval.sampled - Duration::from_millis(1), 500)
            .is_none());
        assert!(interval.project().is_none());
    }
    #[tokio::test]
    async fn a17_nested_issuer_cannot_restore_a_lost_or_expired_clock() {
        assert!(request_time().is_none());
        let mut expired = host();
        expired.until = expired.sampled;
        for window in [None, Some(expired)] {
            with_request_time(window, async {
                with_request_time(Some(host()), async {
                    assert_eq!(request_time(), Some(None))
                })
                .await
            })
            .await;
        }
        let first = host();
        with_request_time(Some(first), async {
            with_request_time(Some(host()), async {
                assert_eq!(request_time().flatten().unwrap().until, first.until)
            })
            .await;
        })
        .await;
    }
}
