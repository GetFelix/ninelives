// Test arithmetic on small, known values.
#![allow(clippy::arithmetic_side_effects)]

use super::*;

const S: i128 = 1_000_000_000;
const HOUR: i128 = 3600 * S;
/// A boot's wall clock at its start, an RTC read.
const START: i128 = 1_766_000_000 * S;

/// A reading at `boot` with the clock's place at `place` and no slew.
fn at(boot: i128, place: i128, synced: bool) -> Sample {
    slewed(boot, place, 0, synced)
}

/// A reading at `boot` (the raw clock too) with the clock's place at
/// `place` and the adjusted clocks `gained` ahead of the raw one.
fn slewed(boot: i128, place: i128, gained: i128, synced: bool) -> Sample {
    Sample {
        boot_ns: boot + gained,
        real_ns: START + place + boot + gained,
        mono_ns: boot + gained,
        raw_ns: boot,
        synced,
    }
}

/// A watch that has had its first reading, at boot 1 s.
fn started(synced: bool) -> Watch {
    let mut w = Watch::default();
    assert_eq!(w.read(at(S, 0, synced), false, false), None);
    w
}

#[test]
fn before_the_sync_with_no_holder_any_step_passes() {
    let mut w = started(false);
    assert_eq!(w.stepped(at(2 * S, 3 * HOUR, false), false), None);
    assert_eq!(w.stepped(at(3 * S, -HOUR, false), false), None);
}

#[test]
fn with_a_holder_one_step_of_sixty_seconds_passes_before_the_sync() {
    let mut w = started(false);
    assert_eq!(w.stepped(at(2 * S, 60 * S, false), true), None);
    // A second, however small.
    assert_eq!(
        w.stepped(at(3 * S, 60 * S + S / 2, false), true),
        Some(Breach::StepBeforeSync(500))
    );
}

#[test]
fn with_a_holder_a_step_of_sixty_one_seconds_before_the_sync_is_a_breach() {
    let mut w = started(false);
    assert_eq!(
        w.stepped(at(2 * S, -61 * S, false), true),
        Some(Breach::StepBeforeSync(-61_000))
    );
}

#[test]
fn the_step_that_lands_with_the_first_sync_is_judged_before_it() {
    // The client steps and reports the sync between two readings.
    let mut w = started(false);
    assert_eq!(w.stepped(at(2 * S, 30 * S, true), true), None);
    assert!(w.synced());
    // From then on the bound is a second.
    assert_eq!(w.stepped(at(3 * S, 31 * S, true), true), None);
    assert_eq!(
        w.stepped(at(4 * S, 31 * S + 1_100_000_000, true), true),
        Some(Breach::Step(1100))
    );
}

#[test]
fn after_the_sync_a_one_second_step_passes_and_more_does_not() {
    let mut w = started(true);
    assert_eq!(w.stepped(at(2 * S, -S, true), false), None);
    assert_eq!(
        w.stepped(at(3 * S, -S + S + 1_000_000, true), false),
        Some(Breach::Step(1001))
    );
}

#[test]
fn an_hour_a_thousand_ppm_fast_passes_and_one_more_does_not() {
    let mut w = started(true);
    // 1000 ppm of an hour is 3.6 s; a slew leaves the place alone.
    let ok = 3_600_000_000;
    assert_eq!(w.read(slewed(S + HOUR, 0, ok, true), true, false), None);
    let over = ok + 3_600_000_000 + 3_600_000;
    assert_eq!(
        w.read(slewed(S + 2 * HOUR, 0, over, true), true, false),
        Some(Breach::Slew(3603))
    );
}

#[test]
fn a_clock_run_slow_is_caught_too() {
    let mut w = started(true);
    assert_eq!(
        w.read(slewed(S + HOUR, 0, -360 * S, true), true, false),
        Some(Breach::Slew(-360_000))
    );
}

#[test]
fn a_step_moves_the_place_and_not_the_rate() {
    let mut w = started(true);
    assert_eq!(w.stepped(at(S + HOUR / 2, S, true), false), None);
    assert_eq!(
        w.read(slewed(S + HOUR, S, 1_000_000, true), true, false),
        None
    );
}

#[test]
fn small_steps_after_the_sync_add_up_to_one_second_an_hour() {
    let mut w = started(true);
    // Half a second forward, then back: a second in all, which passes.
    assert_eq!(w.stepped(at(2 * S, S / 2, true), false), None);
    assert_eq!(w.stepped(at(3 * S, 0, true), false), None);
    // 60 ms more takes the hour past it and its 50 ms for the reads.
    assert_eq!(
        w.stepped(at(4 * S, 60_000_000, true), false),
        Some(Breach::Step(60))
    );
    // The next hour starts its count again.
    let mut w = started(true);
    assert_eq!(w.stepped(at(2 * S, S, true), false), None);
    assert_eq!(w.read(at(S + HOUR, S, true), true, false), None);
    assert_eq!(w.stepped(at(S + HOUR + S, 0, true), false), None);
}

#[test]
fn before_the_sync_the_rate_is_checked_once_a_holder_has_started() {
    // With no holder, nothing marks it.
    let mut w = started(false);
    assert_eq!(
        w.read(slewed(S + HOUR, 0, 10 * S, false), true, false),
        None
    );
    // A holder's first reading sets the mark; the hour after it is checked.
    assert_eq!(
        w.read(slewed(S + HOUR + 1, 0, 10 * S, false), false, true),
        None
    );
    assert_eq!(
        w.read(slewed(S + 2 * HOUR + 1, 0, 20 * S, false), true, true),
        Some(Breach::Slew(10_000))
    );
}

#[test]
fn with_no_holder_the_first_sync_sets_the_mark() {
    let mut w = started(false);
    assert_eq!(
        w.read(slewed(S + HOUR, 0, 10 * S, true), false, false),
        None
    );
    assert_eq!(
        w.read(slewed(S + 2 * HOUR, 0, 20 * S, true), true, false),
        Some(Breach::Slew(10_000))
    );
}

#[test]
fn the_first_reading_only_sets_the_place() {
    let mut w = Watch::default();
    assert_eq!(w.stepped(at(S, 5 * HOUR, false), true), None);
    assert_eq!(w.stepped(at(2 * S, 5 * HOUR, false), true), None);
}

#[test]
fn each_breach_names_its_kind_and_size() {
    assert_eq!(Breach::Step(2).result(), "step");
    assert_eq!(Breach::StepBeforeSync(-3).result(), "step before sync");
    assert_eq!(Breach::Slew(4).result(), "slew");
    assert_eq!(Breach::StepBeforeSync(-3).ms(), -3);
}

#[test]
fn a_leap_second_passes_however_the_two_clock_reads_fall() {
    // The place is two reads; a leap second is exactly 1 s, read a little
    // over or under.
    for jitter in [-40_000_000, -3_000, 0, 7_000, 40_000_000] {
        let mut w = started(true);
        assert_eq!(
            w.stepped(at(2 * S, S + jitter, true), false),
            None,
            "{jitter}"
        );
        let mut w = started(true);
        assert_eq!(
            w.stepped(at(2 * S, -S - jitter, true), false),
            None,
            "{jitter}"
        );
    }
    // 1.1 s still fails.
    let mut w = started(true);
    assert_eq!(
        w.stepped(at(2 * S, 1_100_000_000, true), false),
        Some(Breach::Step(1100))
    );
}

#[test]
fn an_hourly_reading_soon_after_the_mark_keeps_it() {
    let mut w = started(false);
    // The first sync sets the mark half a second before an hourly reading.
    assert_eq!(w.read(slewed(HOUR, 0, 0, true), false, false), None);
    // 1 ms over half a second is 2000 ppm: too short a span to judge, so
    // skipped, not a breach.
    assert_eq!(
        w.read(slewed(HOUR + S / 2, 0, 1_000_000, true), true, false),
        None
    );
    // The mark stayed, so the next hour is measured from the sync.
    assert_eq!(
        w.read(slewed(2 * HOUR, 0, 10 * S, true), true, false),
        Some(Breach::Slew(10_000))
    );
}

#[test]
fn bare_metal_first_boot_bounds_allow_dead_battery_jump_into_valid_window() {
    let build = Duration::from_secs(1_800_000_000);
    let max_forward = Duration::from_secs(365 * 86_400);
    let mut w = Watch::with_bounds(build, max_forward);
    // Board with no battery starts at Unix epoch 0.
    let epoch = Sample {
        boot_ns: S,
        real_ns: S,
        mono_ns: S,
        raw_ns: S,
        synced: false,
    };
    assert_eq!(w.read(epoch, false, false), None);
    // First NTS update jumps 57 years forward to a week past build time: passes.
    let valid = Sample {
        boot_ns: 2 * S,
        real_ns: i128::from(build.as_secs() + 7 * 86_400) * S,
        mono_ns: 2 * S,
        raw_ns: 2 * S,
        synced: true,
    };
    assert_eq!(w.stepped(valid, false), None);
    assert!(w.synced());
}

#[test]
fn bare_metal_first_boot_bounds_reject_step_before_build_or_past_max_forward() {
    let build = Duration::from_secs(1_800_000_000);
    let max_forward = MAX_FORWARD_FROM_BUILD;
    let initial = Sample {
        boot_ns: S,
        real_ns: i128::from(build.as_secs()) * S,
        mono_ns: S,
        raw_ns: S,
        synced: false,
    };

    // Step before build time is a breach.
    let mut w = Watch::with_bounds(build, max_forward);
    assert_eq!(w.read(initial, false, false), None);
    let before = Sample {
        boot_ns: 2 * S,
        real_ns: i128::from(build.as_secs()) * S - 10 * S,
        mono_ns: 2 * S,
        raw_ns: 2 * S,
        synced: false,
    };
    let breach = w.stepped(before, false).expect("before build must breach");
    assert_eq!(breach.result(), "step before build");
    assert!(breach.ms() < 0);

    // Exact ceiling passes; 1 second past ceiling breaches.
    let mut w = Watch::with_bounds(build, max_forward);
    assert_eq!(w.read(initial, false, false), None);
    let exact_max = i128::from(build.as_secs() + max_forward.as_secs()) * S;
    let at_max = Sample {
        boot_ns: 2 * S,
        real_ns: exact_max,
        mono_ns: 2 * S,
        raw_ns: 2 * S,
        synced: false,
    };
    assert_eq!(w.stepped(at_max, false), None);

    let past_max = Sample {
        boot_ns: 3 * S,
        real_ns: exact_max + S,
        mono_ns: 3 * S,
        raw_ns: 3 * S,
        synced: false,
    };
    let breach = w
        .stepped(past_max, false)
        .expect("past max forward must breach");
    assert_eq!(breach.result(), "step past forward bound");
    assert!(breach.ms() >= 0);

    // Even a first-wakeup step (before any read) cannot escape the bounds.
    let mut w = Watch::with_bounds(build, max_forward);
    assert_eq!(
        w.stepped(before, false).map(Breach::result),
        Some("step before build")
    );
    let mut w = Watch::with_bounds(build, max_forward);
    assert_eq!(
        w.stepped(past_max, false).map(Breach::result),
        Some("step past forward bound")
    );
}

#[test]
fn build_time_uses_source_date_epoch_clamped_at_floor() {
    assert_eq!(build_time(None), BUILD_FLOOR);
    assert_eq!(build_time(Some("0")), BUILD_FLOOR);
    assert_eq!(build_time(Some("1797292799")), BUILD_FLOOR);
    assert_eq!(build_time(Some("1797379200")), 1_797_379_200);
    assert_eq!(parse_epoch(""), None);
    assert_eq!(parse_epoch("-1"), None);
    assert_eq!(parse_epoch("abc"), None);
    assert!(BUILD_TIME.as_secs() >= BUILD_FLOOR);
}
