// Test arithmetic on small, known values.
#![allow(clippy::arithmetic_side_effects)]

use std::time::Duration;

use super::*;
use crate::machine::{Action, BootOutcome, Event, Machine};
use crate::record::{Header, MachineState, Record, encode_json};

const HOUR: Duration = Duration::from_secs(3600);

/// Boot ids, one per boot a test writes.
fn id(n: usize) -> String {
    format!("00000000-0000-4000-8000-{n:012}")
}

/// One earlier boot's records, written by the real encoder.
struct Boot {
    n: usize,
    lines: Vec<u8>,
}

impl Boot {
    fn new(n: usize) -> Boot {
        Boot {
            n,
            lines: Vec::new(),
        }
    }

    fn put(mut self, mono: Duration, wall: Option<Duration>, record: Record) -> Boot {
        let id = id(self.n);
        let header = Header {
            boot: Some(&id),
            mono,
            wall,
            dropped: 0,
        };
        encode_json(&mut self.lines, &header, &record);
        self
    }

    /// The `previous shutdown` record with its count, at 2 s.
    fn counted(self, count: u64) -> Boot {
        self.put(
            Duration::from_secs(2),
            None,
            Record {
                step: Some("previous shutdown"),
                result: Some("clean"),
                boot_count: Some(count),
                ..Record::new(MachineState::Up)
            },
        )
    }

    fn loss(self, mono: Duration) -> Boot {
        self.put(
            mono,
            None,
            Record {
                service: Some("felixd"),
                action: Some("reboot"),
                step: Some(STEP),
                ..Record::new(MachineState::Degraded)
            },
        )
    }

    fn refused(self, mono: Duration) -> Boot {
        self.put(
            mono,
            None,
            Record {
                service: Some("felixd"),
                step: Some(STEP),
                result: Some("limit reached"),
                ..Record::new(MachineState::Degraded)
            },
        )
    }

    /// The boot's last record, which sets its uptime.
    fn until(self, mono: Duration) -> Boot {
        self.put(
            mono,
            None,
            Record {
                step: Some("uptime"),
                ..Record::new(MachineState::Up)
            },
        )
    }
}

fn file(boots: Vec<Boot>) -> Vec<u8> {
    boots.into_iter().flat_map(|b| b.lines).collect()
}

fn read(boots: Vec<Boot>) -> Ledger {
    let bytes = file(boots);
    Ledger::read((&[], true), (&bytes, true))
}

#[test]
fn a_first_boot_counts_one_and_may_reboot() {
    let l = Ledger::read((&[], true), (&[], true));
    assert_eq!(l.count, 1);
    assert!(l.complete);
    assert_eq!(l.verdict(Duration::ZERO, 0), Verdict::Reboot);
}

#[test]
fn each_boot_counts_one_more_than_the_last() {
    let l = read(vec![
        Boot::new(1).counted(1).until(HOUR),
        Boot::new(2).counted(2).until(HOUR),
    ]);
    assert_eq!(l.count, 3);
    assert!(l.complete);
    assert_eq!(l.reach, 2 * HOUR);
}

#[test]
fn two_reboots_spread_over_several_boots_within_a_day_refuse_a_third() {
    // Reboots 10 h and 2 h of uptime back from this boot's start.
    let l = read(vec![
        Boot::new(1).counted(1).until(20 * HOUR),
        Boot::new(2).counted(2).loss(HOUR).until(5 * HOUR),
        Boot::new(3).counted(3).until(3 * HOUR),
        Boot::new(4).counted(4).loss(3 * HOUR).until(5 * HOUR),
    ]);
    assert_eq!(l.recent, [Some(2 * HOUR), Some(12 * HOUR)]);
    assert_eq!(l.verdict(HOUR, 0), Verdict::LimitReached);
    // 12 h more of this boot moves the older one out of the window.
    assert_eq!(l.verdict(12 * HOUR, 0), Verdict::Reboot);
    // A reboot this boot already made counts too.
    assert_eq!(l.verdict(12 * HOUR, 1), Verdict::LimitReached);
}

#[test]
fn two_reboots_just_over_a_day_back_allow_one() {
    let l = read(vec![
        Boot::new(1).counted(1).loss(HOUR).until(2 * HOUR),
        Boot::new(2).counted(2).loss(HOUR).until(25 * HOUR),
    ]);
    // 24 h and 26 h back.
    assert_eq!(l.recent, [Some(24 * HOUR), Some(26 * HOUR)]);
    assert_eq!(l.verdict(Duration::from_secs(1), 0), Verdict::Reboot);
    assert_eq!(l.verdict(Duration::ZERO, 1), Verdict::Reboot);
}

#[test]
fn a_refused_reboot_is_not_counted() {
    let l = read(vec![
        Boot::new(1)
            .counted(1)
            .refused(HOUR)
            .refused(2 * HOUR)
            .until(3 * HOUR),
    ]);
    assert_eq!(l.recent, [None, None]);
    assert_eq!(l.verdict(Duration::ZERO, 0), Verdict::Reboot);
}

#[test]
fn the_wall_clock_changes_nothing() {
    let walls = [
        None,
        Some(Duration::ZERO),
        Some(Duration::from_secs(4_000_000_000)),
    ];
    let ledgers: Vec<Ledger> = walls
        .into_iter()
        .map(|wall| {
            let first = Boot::new(1).counted(1).put(
                HOUR,
                wall,
                Record {
                    service: Some("felixd"),
                    action: Some("reboot"),
                    step: Some(STEP),
                    ..Record::new(MachineState::Degraded)
                },
            );
            read(vec![first.until(2 * HOUR)])
        })
        .collect();
    assert!(ledgers.windows(2).all(|w| w[0] == w[1]));
}

#[test]
fn a_torn_record_inside_a_boot_stops_the_count() {
    let mut torn = Boot::new(2).counted(2).loss(HOUR);
    torn.lines.extend_from_slice(b"{\"v\":1,\"boot\":\"cut\n");
    let l = read(vec![
        Boot::new(1).counted(1).until(HOUR),
        torn.until(2 * HOUR),
    ]);
    assert_eq!(l.count, 3);
    assert!(!l.complete);
    assert_eq!(l.reach, Duration::ZERO);
    assert_eq!(l.verdict(HOUR, 0), Verdict::CountUnknown);
}

#[test]
fn a_power_cut_tearing_a_boots_last_line_is_not_a_torn_record() {
    let mut cut = Boot::new(1).counted(1).loss(HOUR).until(2 * HOUR);
    cut.lines
        .extend_from_slice(b"{\"v\":1,\"boot\":\"00000000-00");
    // The next boot starts its first line on a new one.
    cut.lines.push(b'\n');
    let l = read(vec![cut, Boot::new(2).counted(2).until(HOUR)]);
    assert!(l.complete);
    assert_eq!(l.recent, [Some(2 * HOUR), None]);
    // And as the newest boot, with nothing after it.
    let mut last = Boot::new(1).counted(1).until(HOUR);
    last.lines.extend_from_slice(b"{\"v\":1,\"bo");
    let l = read(vec![last]);
    assert!(l.complete);
    assert_eq!(l.count, 2);
}

#[test]
fn two_torn_lines_between_boots_stop_the_count() {
    let mut boot = Boot::new(1).counted(1).until(HOUR);
    boot.lines.extend_from_slice(b"junk\nmore junk\n");
    let l = read(vec![boot, Boot::new(2).counted(2).until(HOUR)]);
    assert!(!l.complete);
    assert_eq!(l.reach, HOUR);
    assert_eq!(l.verdict(HOUR, 0), Verdict::CountUnknown);
}

#[test]
fn a_gap_in_the_counter_stops_the_count() {
    let l = read(vec![
        Boot::new(1).counted(1).until(HOUR),
        Boot::new(3).counted(3).until(HOUR),
    ]);
    assert_eq!(l.count, 4);
    assert!(!l.complete);
    assert_eq!(l.reach, HOUR);
    assert_eq!(l.verdict(HOUR, 0), Verdict::CountUnknown);
}

#[test]
fn a_boot_without_a_count_starts_a_new_one_that_waits_a_day() {
    // An earlier boot that wrote no count, as before this was built or
    // after a power cut before the count was written.
    let l = read(vec![
        Boot::new(1).until(30 * HOUR),
        Boot::new(2).until(HOUR),
    ]);
    assert_eq!(l.count, 1);
    assert!(!l.complete);
    assert_eq!(l.verdict(HOUR, 0), Verdict::CountUnknown);
    // A day of counted uptime later, the count reaches far enough.
    let l = read(vec![
        Boot::new(1).until(30 * HOUR),
        Boot::new(2).counted(1).until(23 * HOUR),
    ]);
    assert_eq!(l.verdict(HOUR, 0), Verdict::Reboot);
    assert_eq!(l.verdict(Duration::ZERO, 0), Verdict::CountUnknown);
}

#[test]
fn records_reaching_a_day_back_need_not_reach_the_first_boot() {
    let l = read(vec![
        Boot::new(5).counted(5).until(HOUR),
        Boot::new(6).counted(6).until(30 * HOUR),
    ]);
    assert!(!l.complete);
    assert_eq!(l.verdict(Duration::ZERO, 0), Verdict::Reboot);
}

#[test]
fn a_boot_seen_again_after_another_or_going_back_in_time_is_torn() {
    let again = read(vec![
        Boot::new(1).counted(1).until(HOUR),
        Boot::new(2).counted(2).until(HOUR),
        Boot::new(1).until(2 * HOUR),
    ]);
    assert_eq!(again.reach, Duration::ZERO);
    assert!(!again.complete);
    let back = read(vec![Boot::new(1).counted(1).until(2 * HOUR).until(HOUR)]);
    assert!(!back.complete);
    let recount = read(vec![Boot::new(1).counted(1).counted(7).until(HOUR)]);
    assert!(!recount.complete);
}

#[test]
fn a_boot_split_by_rotation_reads_as_one() {
    let older = Boot::new(1).counted(1).loss(HOUR).lines;
    let newer = Boot::new(1).until(3 * HOUR).lines;
    let l = Ledger::read((&older, true), (&newer, true));
    assert_eq!(l.count, 2);
    assert!(l.complete);
    assert_eq!(l.recent, [Some(2 * HOUR), None]);
}

#[test]
fn a_file_read_only_in_part_cannot_be_complete() {
    let mut bytes = b"me\":1}\n".to_vec();
    bytes.extend(file(vec![Boot::new(1).counted(1).until(HOUR)]));
    let l = Ledger::read((&[], true), (&bytes, false));
    assert!(!l.complete);
    assert_eq!(l.reach, HOUR);
    // Only torn lines: nothing to count with.
    let l = Ledger::read((&[], true), (b"junk\n", true));
    assert!(!l.complete);
    assert_eq!(l.verdict(Duration::ZERO, 0), Verdict::CountUnknown);
}

#[test]
fn lines_without_a_boot_id_or_with_odd_numbers_are_torn() {
    for bad in [
        "{\"v\":1,\"boot\":null,\"mono_ms\":5,\"wall_ms\":null,\"machine\":\"up\"}\n",
        "{\"v\":1,\"boot\":\"00000000-0000-4000-8000-000000000002\",\"mono_ms\":x,\"wall_ms\":null,\"machine\":\"up\"}\n",
        "{\"v\":1,\"boot\":\"00000000-0000-4000-8000-000000000002\",\"mono_ms\":99999999999999999999999,\"wall_ms\":null,\"machine\":\"up\"}\n",
        "{\"v\":1,\"boot\":\"00000000-0000-4000-8000-000000000002\",\"mono_ms\":5,\"wall_ms\":null,\"machine\":\"up\",\"boot_count\":}\n",
    ] {
        let mut boot = Boot::new(2).counted(2);
        boot.lines.extend_from_slice(bad.as_bytes());
        let l = read(vec![Boot::new(1).counted(1).until(HOUR), boot.until(HOUR)]);
        assert!(!l.complete, "{bad}");
        assert_eq!(l.reach, Duration::ZERO, "{bad}");
    }
}

impl Boot {
    /// An hourly `uptime` record as PID 1 writes it once its count is out.
    fn stamped_uptime(self, mono: Duration, count: u64) -> Boot {
        let record = Record {
            step: Some(UPTIME),
            ..Record::new(MachineState::Up)
        };
        self.put(mono, None, stamp(record, Some(count)))
    }
}

#[test]
fn the_machine_s_records_carry_the_count_and_a_service_s_do_not() {
    let uptime = Record {
        step: Some(UPTIME),
        ..Record::new(MachineState::Up)
    };
    assert_eq!(stamp(uptime, Some(4)).boot_count, Some(4));
    let up = Record::new(MachineState::Up);
    assert_eq!(stamp(up, Some(4)).boot_count, Some(4));
    // A stop's records name the step they are about.
    let stopping = Record {
        action: Some("poweroff"),
        step: Some("power button"),
        ..Record::new(MachineState::Stopping)
    };
    assert_eq!(stamp(stopping, Some(4)).boot_count, Some(4));
    // Before the count is out, nothing changes.
    assert_eq!(stamp(up, None), up);
    // A service's record is left as it is.
    let service = Record {
        service: Some("felixd"),
        state: Some("running"),
        ..Record::new(MachineState::Up)
    };
    assert_eq!(stamp(service, Some(4)), service);
    let loss = Record {
        service: Some("felixd"),
        action: Some("reboot"),
        step: Some(STEP),
        ..Record::new(MachineState::Degraded)
    };
    assert_eq!(stamp(loss, Some(4)), loss);
    // `previous shutdown` keeps its own.
    let previous = Record {
        step: Some("previous shutdown"),
        boot_count: Some(4),
        ..Record::new(MachineState::Booting)
    };
    assert_eq!(stamp(previous, Some(9)).boot_count, Some(4));
}

#[test]
fn a_boot_whose_previous_shutdown_rotated_out_keeps_its_count() {
    // Boot 2 flooded: its `previous shutdown` record is gone, and its
    // records start with an uptime record that carries its count (#255).
    let l = read(vec![
        Boot::new(1).counted(1).loss(HOUR).until(2 * HOUR),
        Boot::new(2)
            .stamped_uptime(HOUR, 2)
            .loss(3 * HOUR)
            .stamped_uptime(4 * HOUR, 2),
    ]);
    assert_eq!(l.count, 3);
    assert!(l.complete);
    assert_eq!(l.reach, 6 * HOUR);
    // Both reboots still count: 1 h and 5 h of uptime back.
    assert_eq!(l.recent, [Some(HOUR), Some(5 * HOUR)]);
    assert_eq!(l.verdict(HOUR, 0), Verdict::LimitReached);
}

#[test]
fn an_ordered_shutdown_carries_the_count_past_a_flood() {
    // All that is left of boot 1 is a flood's last record and what its
    // shutdown wrote, as PID 1 writes it (#255).
    let at = Duration::from_secs(5);
    let (mut machine, _) = Machine::start(BootOutcome::Up, at);
    let actions = machine.handle(at, Event::PowerButton);
    let mut boot = Boot::new(1).put(
        at,
        None,
        Record {
            step: Some("flood"),
            ..Record::new(MachineState::Up)
        },
    );
    for action in actions {
        if let Action::Record(record) = action {
            boot = boot.put(at, None, stamp(record, Some(1)));
        }
    }
    let l = read(vec![boot]);
    assert_eq!(l.count, 2);
    assert!(l.complete);
}
