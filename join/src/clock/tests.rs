//! The clock rules, with a fake kernel state and fake times.
#![allow(clippy::arithmetic_side_effects)]

use super::*;

const BUILD: Duration = Duration::from_secs(1_780_000_000);
const SYNCED: ClockState = ClockState { synchronized: true };

#[test]
fn a_synchronized_clock_after_the_build_is_ready() {
    assert_eq!(ready(SYNCED, Some(BUILD), BUILD), Ok(()));
    assert_eq!(
        ready(SYNCED, Some(BUILD + Duration::from_secs(86_400)), BUILD),
        Ok(())
    );
}

#[test]
fn an_unsynchronized_clock_waits_whatever_it_reads() {
    let unsynced = ClockState {
        synchronized: false,
    };
    assert_eq!(
        ready(unsynced, Some(BUILD + Duration::from_secs(10)), BUILD),
        Err(ClockWait::Unsynchronized)
    );
    assert_eq!(ready(unsynced, None, BUILD), Err(ClockWait::Unsynchronized));
}

#[test]
fn a_clock_before_the_build_waits() {
    // A board with no battery starts in 1970, or at its build date.
    assert_eq!(
        ready(SYNCED, Some(Duration::from_secs(5)), BUILD),
        Err(ClockWait::BeforeBuild {
            now: 5,
            build: BUILD.as_secs()
        })
    );
    assert!(ready(SYNCED, Some(BUILD - Duration::from_nanos(1)), BUILD).is_err());
    assert_eq!(ready(SYNCED, None, BUILD), Err(ClockWait::Unreadable));
}

#[test]
fn the_issuer_may_differ_by_sixty_seconds_and_no_more() {
    let local = BUILD + Duration::from_secs(1000);
    for gap in [0, 1, 59, 60] {
        let d = Duration::from_secs(gap);
        assert_eq!(cross_check(local, local + d), Ok(()), "+{gap}");
        assert_eq!(cross_check(local, local - d), Ok(()), "-{gap}");
    }
    let over = MAX_SKEW + Duration::from_millis(1);
    assert!(cross_check(local, local + over).is_err());
    assert!(cross_check(local, local - over).is_err());
    // Two minutes off, the test plan's case.
    let e = cross_check(local, local + Duration::from_secs(120)).unwrap_err();
    assert_eq!(e.issuer - e.local, 120);
}

#[test]
fn a_clock_past_the_maximum_forward_bound_waits() {
    let max = BUILD + MAX_FORWARD_FROM_BUILD;
    assert_eq!(ready(SYNCED, Some(max), BUILD), Ok(()));
    assert_eq!(
        ready(SYNCED, Some(max + Duration::from_nanos(1)), BUILD),
        Err(ClockWait::AfterMaxForward {
            now: max.as_secs(),
            max: max.as_secs(),
        })
    );
    let far = max + Duration::from_secs(365 * 86_400);
    let err = ready(SYNCED, Some(far), BUILD).unwrap_err();
    assert_eq!(
        err,
        ClockWait::AfterMaxForward {
            now: far.as_secs(),
            max: max.as_secs(),
        }
    );
    let msg = err.to_string();
    assert!(msg.contains("maximum forward bound"), "{msg}");
    assert!(msg.contains(&far.as_secs().to_string()), "{msg}");
    assert!(msg.contains(&max.as_secs().to_string()), "{msg}");
    // Near Duration::MAX saturates cleanly instead of overflowing.
    assert_eq!(ready(SYNCED, Some(Duration::MAX), Duration::MAX), Ok(()));
}
