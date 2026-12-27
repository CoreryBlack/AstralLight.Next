//! A verifier's read timestamp can be inside the node's uncertainty
//! interval. It cannot advance a clock. A proof becomes usable only when
//! the lower endpoint reaches it, before admitting the boot or voting APPLIED.
use super::{Control, Image, Phase};
use astral_generation::{Error, TimeWindow};
use std::time::Instant;

fn boundary(window: TimeWindow, second: i64) -> Result<Option<(i64, Instant)>, Error> {
    let at = second.checked_mul(1_000_000).ok_or(Error::Invalid)?;
    if second <= 0 || window.seconds().is_none() || at > window.upper_us {
        return Err(Error::Isolated);
    }
    if window.lower_us >= at {
        return Ok(None);
    }
    // Use the same drift bound and exclusive horizon as gateway requests.
    // This is only a wake-up hint. Eligibility is checked again on wake-up.
    let wake = window.gateway_floor(at / 1000).ok_or(Error::Isolated)?;
    Ok(Some((at, wake)))
}

fn check(control: &Control, image: &Image) -> Result<Option<(i64, Instant)>, Error> {
    let window = control.clock().now().ok_or(Error::Isolated)?;
    boundary(window, image.root.verification_floor())
}

pub(super) fn pending(control: &Control, image: &Image) -> Result<Option<i64>, Error> {
    Ok(check(control, image)?.map(|(at, _)| at))
}

pub(in super::super) async fn await_initial_time(
    control: &Control,
    image: &Image,
) -> Result<(), Error> {
    if let Some((_, wake)) = check(control, image)? {
        let wait = Phase::start("verification_wait", control.cluster().instance().boot);
        tokio::time::sleep_until(wake.into()).await;
        if check(control, image)?.is_some() {
            return Err(Error::Isolated);
        }
        wait.finish();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::{schedule::Schedule, Id};
    use super::*;
    use std::time::Duration;

    fn sample() -> TimeWindow {
        let sampled = Instant::now();
        TimeWindow {
            lower_us: 1_600_000,
            upper_us: 2_420_000,
            sampled,
            until: sampled + Duration::from_secs(1),
        }
    }

    #[test]
    fn a17_verified_second_queues_only_the_affected_installation() {
        let window = sample();
        let (at, wake) = boundary(window, 2).unwrap().unwrap();
        let mut schedule = Schedule::default();
        let affected = Id::from_bytes([1; 16]);
        let separate = Id::from_bytes([2; 16]);
        schedule.at(affected, at);
        schedule.at(separate, window.lower_us);
        schedule.fire(window.lower_us);
        assert_eq!(schedule.dirty.pop_first(), Some(separate));
        let early = window
            .advance(wake - Duration::from_micros(1), 1000)
            .unwrap();
        assert!(boundary(early, 2).unwrap().is_some());
        schedule.fire(early.lower_us);
        assert!(schedule.dirty.is_empty());
        let reached = window.advance(wake, 1000).unwrap();
        assert_eq!(boundary(reached, 2), Ok(None));
        schedule.fire(reached.lower_us);
        assert_eq!(schedule.dirty.pop_first(), Some(affected));
        assert_eq!(boundary(window, 1), Ok(None));
    }

    #[test]
    fn a17_writer_cannot_set_the_clock_or_extend_the_verification_window() {
        let mut window = sample();
        assert_eq!(boundary(window, 3), Err(Error::Isolated));
        assert_eq!(boundary(window, i64::MAX), Err(Error::Invalid));
        assert_eq!(boundary(window, 0), Err(Error::Isolated));
        window.until = boundary(window, 2).unwrap().unwrap().1;
        assert_eq!(boundary(window, 2), Err(Error::Isolated));
        window.until = window.sampled;
        assert_eq!(boundary(window, 1), Err(Error::Isolated));
    }
}
