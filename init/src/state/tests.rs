// Test arithmetic on small, known values.
#![allow(clippy::arithmetic_side_effects)]

use super::*;

const MONO: Duration = Duration::from_millis(1500);
const WALL: Duration = Duration::from_millis(1_700_000_000_123);

fn text(s: &mut Snapshot) -> Option<String> {
    s.take(Some("b00t"), MONO, Some(WALL))
        .map(|b| String::from_utf8(b).unwrap())
}

fn service(name: &'static str, state: &'static str) -> Record {
    Record {
        service: Some(name),
        state: Some(state),
        ..Record::new(MachineState::Up)
    }
}

#[test]
fn the_first_iteration_writes_it_and_an_unchanged_one_does_not() {
    let mut s = Snapshot::new(MachineState::Booting);
    assert_eq!(
        text(&mut s).as_deref(),
        Some(
            "{\"v\":1,\"boot\":\"b00t\",\"mono_ms\":1500,\"wall_ms\":1700000000123,\
             \"machine\":\"booting\",\"longest_iteration_us\":0,\"services\":{}}\n"
        )
    );
    assert_eq!(text(&mut s), None);
}

#[test]
fn machine_and_service_states_are_the_latest_records() {
    let mut s = Snapshot::new(MachineState::Booting);
    text(&mut s);
    s.record(&Record::new(MachineState::Up));
    s.record(&service("time", "starting"));
    s.record(&service("network", "starting"));
    s.record(&service("time", "running"));
    s.iteration(Duration::from_micros(2345));
    assert_eq!(
        text(&mut s).as_deref(),
        Some(
            "{\"v\":1,\"boot\":\"b00t\",\"mono_ms\":1500,\"wall_ms\":1700000000123,\
             \"machine\":\"up\",\"longest_iteration_us\":2345,\
             \"services\":{\"time\":\"running\",\"network\":\"starting\"}}\n"
        )
    );
}

#[test]
fn a_record_that_changes_nothing_writes_nothing() {
    let mut s = Snapshot::new(MachineState::Up);
    s.record(&service("time", "running"));
    text(&mut s);
    // A step record, or a service's state again.
    s.record(&Record {
        step: Some("watchdog"),
        result: Some("pet failed"),
        ..Record::new(MachineState::Up)
    });
    s.record(&service("time", "running"));
    assert_eq!(text(&mut s), None);
    s.record(&Record::new(MachineState::Degraded));
    assert!(text(&mut s).unwrap().contains("\"machine\":\"degraded\""));
}

#[test]
fn the_longest_iteration_changes_it_by_whole_milliseconds() {
    let mut s = Snapshot::new(MachineState::Up);
    text(&mut s);
    s.iteration(Duration::from_micros(400));
    // Longer, but within the same millisecond: kept, not written yet.
    assert_eq!(text(&mut s), None);
    s.iteration(Duration::from_micros(900));
    assert_eq!(text(&mut s), None);
    s.iteration(Duration::from_micros(1200));
    assert!(
        text(&mut s)
            .unwrap()
            .contains("\"longest_iteration_us\":1200")
    );
    // Shorter ones change nothing.
    s.iteration(Duration::from_micros(100));
    assert_eq!(text(&mut s), None);
}

#[test]
fn a_failed_write_is_tried_again() {
    let mut s = Snapshot::new(MachineState::Up);
    assert!(text(&mut s).is_some());
    s.unwritten();
    assert!(text(&mut s).is_some());
    assert_eq!(text(&mut s), None);
}

#[test]
fn without_a_boot_id_or_a_wall_clock_those_are_null() {
    let mut s = Snapshot::new(MachineState::Up);
    let got = String::from_utf8(s.take(None, MONO, None).unwrap()).unwrap();
    assert!(got.starts_with("{\"v\":1,\"boot\":null,\"mono_ms\":1500,\"wall_ms\":null,"));
}
