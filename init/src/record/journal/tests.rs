use std::time::Duration;

use super::{Batch, Journal, RING};
use crate::record::{MachineState, Record};

const BOOT: &str = "0f6e5a7c-1d2b-4c3a-9e8f-7a6b5c4d3e2f";

fn up() -> Record {
    Record::new(MachineState::Up)
}

fn service(name: &'static str) -> Record {
    Record {
        service: Some(name),
        state: Some("running"),
        ..Record::new(MachineState::Booting)
    }
}

fn lines(batch: &Batch) -> Vec<String> {
    String::from_utf8(batch.bytes.clone())
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

#[test]
fn records_leave_in_order_as_json_lines_without_the_prefix() {
    let mut journal = Journal::new();
    journal.push(Duration::from_millis(5), None, &service("time"));
    journal.push(
        Duration::from_millis(9),
        Some(Duration::from_secs(2)),
        &up(),
    );
    let batch = journal.take(Some(BOOT), usize::MAX).unwrap();
    assert_eq!(batch.count, 2);
    assert_eq!(
        lines(&batch),
        [
            format!(
                "{{\"v\":1,\"boot\":\"{BOOT}\",\"mono_ms\":5,\"wall_ms\":null,\
                 \"machine\":\"booting\",\"service\":\"time\",\"state\":\"running\"}}"
            ),
            format!(
                "{{\"v\":1,\"boot\":\"{BOOT}\",\"mono_ms\":9,\"wall_ms\":2000,\
                 \"machine\":\"up\"}}"
            ),
        ]
    );
    assert!(batch.bytes.ends_with(b"\n"));
    assert_eq!(journal.take(Some(BOOT), usize::MAX), None);
}

#[test]
fn a_record_from_before_the_boot_id_was_known_gets_it_when_it_leaves() {
    let mut journal = Journal::new();
    journal.push(Duration::ZERO, None, &up());
    let batch = journal.take(Some(BOOT), usize::MAX).unwrap();
    assert!(lines(&batch)[0].contains(BOOT));
}

#[test]
fn a_full_ring_drops_the_oldest_and_the_next_line_says_how_many() {
    let mut journal = Journal::new();
    for i in 0..RING + 3 {
        journal.push(Duration::from_millis(i as u64), None, &up());
    }
    assert_eq!(journal.len(), RING);
    let batch = journal.take(None, usize::MAX).unwrap();
    assert_eq!(batch.count, RING as u64);
    let lines = lines(&batch);
    assert!(lines[0].contains("\"mono_ms\":3,"), "{}", lines[0]);
    assert!(lines[0].ends_with(",\"dropped\":3}"), "{}", lines[0]);
    assert!(!lines[1].contains("dropped"));
}

#[test]
fn a_batch_stops_at_the_room_and_keeps_the_rest_waiting() {
    let mut journal = Journal::new();
    for _ in 0..3 {
        journal.push(Duration::ZERO, None, &up());
    }
    let one = journal.take(None, usize::MAX).unwrap().bytes.len() / 3;
    for _ in 0..3 {
        journal.push(Duration::ZERO, None, &up());
    }
    assert_eq!(journal.take(None, one - 1), None, "a line is never cut");
    let batch = journal.take(None, one * 2 + 1).unwrap();
    assert_eq!(batch.count, 2);
    assert_eq!(journal.len(), 1);
}

#[test]
fn lines_lost_in_a_failed_write_are_counted_on_the_next() {
    let mut journal = Journal::new();
    journal.push(Duration::ZERO, None, &up());
    let batch = journal.take(None, usize::MAX).unwrap();
    journal.lost(batch.count);
    journal.push(Duration::ZERO, None, &up());
    let next = journal.take(None, usize::MAX).unwrap();
    assert!(lines(&next)[0].ends_with(",\"dropped\":1}"));
}
