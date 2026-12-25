#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use super::*;

#[test]
fn backs_off_then_fails_on_the_fifth_end_in_ten_minutes() {
    let mut r = Restarts::new();
    assert_eq!(r.ended(0), Next::StartIn(1_000));
    assert_eq!(r.ended(5_000), Next::StartIn(2_000));
    assert_eq!(r.ended(10_000), Next::StartIn(4_000));
    assert_eq!(r.ended(20_000), Next::StartIn(8_000));
    assert_eq!(r.ended(30_000), Next::Failed);
    assert!(r.failed());
    // It stays down.
    assert_eq!(r.ended(10 * WINDOW_MS), Next::Failed);
}

#[test]
fn ends_older_than_ten_minutes_are_forgotten() {
    let mut r = Restarts::new();
    for k in 0..20u64 {
        // One end every 3 minutes: never more than 4 in a window.
        assert!(matches!(r.ended(k * 180_000), Next::StartIn(_)), "{k}");
    }
    assert!(!r.failed());
}
