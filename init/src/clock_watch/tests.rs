// Test arithmetic on small, known values.
#![allow(clippy::arithmetic_side_effects)]

use super::*;

const S: i128 = 1_000_000_000;
const HOUR: i128 = 3600 * S;
/// A boot's wall clock at its start, an RTC read.
const START: i128 = 1_766_000_000 * S;

fn at(boot: i128, place: i128, synced: bool) -> Sample {
    Sample {
        boot_ns: boot,
        real_ns: START + place + boot,
        synced,
    }
}

/// A watch that has had its first reading, at boot 1 s.
fn started(synced: bool) -> Watch {
    let mut w = Watch::default();
    assert_eq!(w.read(at(S, 0, synced), false), None);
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
fn an_hour_with_a_thousand_ppm_of_slew_passes_and_one_more_does_not() {
    let mut w = started(true);
    // 1000 ppm of an hour is 3.6 s.
    let ok = 3_600_000_000;
    assert_eq!(w.read(at(S + HOUR, ok, true), true), None);
    let over = ok + 3_600_000_000 + 3_600_000;
    assert_eq!(
        w.read(at(S + 2 * HOUR, over, true), true),
        Some(Breach::Slew(3603))
    );
}

#[test]
fn a_step_inside_the_hour_is_not_counted_as_slew() {
    let mut w = started(true);
    assert_eq!(w.stepped(at(S + HOUR / 2, S, true), false), None);
    // The second it stepped, and 1 ms of slew.
    assert_eq!(w.read(at(S + HOUR, S + 1_000_000, true), true), None);
}

#[test]
fn slew_is_not_checked_before_the_sync() {
    let mut w = started(false);
    assert_eq!(w.read(at(S + HOUR, 10 * S, false), true), None);
    // The first sync sets the mark; the hour after it is checked.
    assert_eq!(w.read(at(S + HOUR + 1, 10 * S, true), false), None);
    assert_eq!(
        w.read(at(S + 2 * HOUR + 1, 20 * S, true), true),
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
