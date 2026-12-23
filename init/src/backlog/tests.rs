//! The backlog: what the terminal has no room for waits, in
//! order, and only what does not fit is dropped (I14, I16).

use std::time::Duration;

use super::*;
use crate::record::{self, Record, Sink};

/// A console that takes at most `room` bytes, then reports itself full,
/// or fails every write once `broken` is set.
struct Fake {
    out: Vec<u8>,
    room: usize,
    broken: bool,
}

impl Fake {
    fn new(room: usize) -> Fake {
        Fake {
            out: Vec::new(),
            room,
            broken: false,
        }
    }
    fn write(&mut self, bytes: &[u8]) -> Option<usize> {
        if self.broken {
            return None;
        }
        let n = bytes.len().min(self.room);
        self.out.extend_from_slice(&bytes[..n]);
        self.room = self.room.saturating_sub(n);
        Some(n)
    }
}

#[test]
fn what_fits_goes_out_at_once() {
    let mut b = Backlog::default();
    let mut f = Fake::new(100);
    assert_eq!(b.send(b"one\n", |x| f.write(x)), (Some(4), 0));
    assert!(b.is_empty());
    assert_eq!(f.out, b"one\n");
}

#[test]
fn what_has_no_room_waits_and_goes_out_in_order() {
    let mut b = Backlog::default();
    let mut f = Fake::new(6);
    // Part of the first goes out; the rest waits, and so does the next.
    assert_eq!(b.send(b"first\nsecond\n", |x| f.write(x)), (Some(13), 0));
    assert_eq!(b.send(b"third\n", |x| f.write(x)), (Some(6), 0));
    assert_eq!(f.out, b"first\n");
    f.room = 4;
    assert_eq!(b.flush(&mut |x| f.write(x)), Ok(()));
    assert_eq!(f.out, b"first\nseco");
    f.room = 100;
    assert_eq!(b.send(b"fourth\n", |x| f.write(x)), (Some(7), 0));
    assert!(b.is_empty());
    assert_eq!(f.out, b"first\nsecond\nthird\nfourth\n");
}

#[test]
fn only_what_does_not_fit_in_the_backlog_is_dropped() {
    let mut b = Backlog::default();
    let mut f = Fake::new(0);
    let record = vec![b'x'; 1000];
    let mut held = 0;
    while held + record.len() <= BACKLOG_MAX {
        assert_eq!(b.send(&record, |x| f.write(x)), (Some(1000), 0));
        held += record.len();
    }
    // Full: nothing of it went out and nothing more is held.
    assert_eq!(b.send(&record, |x| f.write(x)), (Some(0), 0));
    assert_eq!(b.bytes.len(), held);
    // When the console takes some, the backlog goes first, and the record
    // waits behind it because it now fits.
    f.room = 1500;
    assert_eq!(b.send(&record, |x| f.write(x)), (Some(1000), 0));
    assert_eq!(f.out.len(), 1500);
    assert_eq!(b.bytes.len(), held - 1500 + 1000);
}

#[test]
fn a_broken_console_loses_what_it_held_and_says_how_many_lines() {
    let mut b = Backlog::default();
    let mut f = Fake::new(0);
    for _ in 0..3 {
        assert_eq!(b.send(b"line\n", |x| f.write(x)), (Some(5), 0));
    }
    f.broken = true;
    assert_eq!(b.flush(&mut |x| f.write(x)), Err(3));
    assert!(b.is_empty());
    // A failed write with nothing held is the record's own failure.
    assert_eq!(b.send(b"next\n", |x| f.write(x)), (None, 0));
    // A failed flush counts at least one line, even a cut one.
    f.broken = false;
    assert_eq!(b.send(b"cut", |x| f.write(x)), (Some(3), 0));
    f.broken = true;
    assert_eq!(b.send(b"after\n", |x| f.write(x)), (None, 1));
}

#[test]
fn a_flush_stops_when_the_console_is_full() {
    let mut b = Backlog::default();
    let mut f = Fake::new(0);
    assert_eq!(b.send(b"held\n", |x| f.write(x)), (Some(5), 0));
    let mut calls = 0;
    assert_eq!(
        b.flush(&mut |x| {
            calls += 1;
            f.write(x)
        }),
        Ok(())
    );
    assert_eq!(calls, 1);
    assert_eq!(b.bytes, b"held\n");
}

#[test]
fn a_record_held_for_the_console_is_not_counted_as_dropped() {
    let mut sink = Sink::new();
    let mut backlog = Backlog::default();
    let mut f = Fake::new(10);
    let record = Record::new(record::MachineState::Booting);
    let mut lines = Vec::new();
    for _ in 0..3 {
        sink.emit(Duration::ZERO, None, &record, |bytes| {
            lines.push(bytes.to_vec());
            backlog.send(bytes, |x| f.write(x)).0
        });
    }
    f.room = usize::MAX / 2;
    assert_eq!(backlog.flush(&mut |x| f.write(x)), Ok(()));
    let text = String::from_utf8(f.out).unwrap();
    assert_eq!(text.lines().count(), 3, "{text}");
    assert!(!text.contains("dropped"), "{text}");
}

#[test]
fn a_spent_round_writes_nothing_and_the_rest_waits() {
    let pace = Pace::until(Duration::from_millis(10), true);
    let mut called = false;
    let took = pace.write(Duration::from_millis(10), b"late\n", |_| {
        called = true;
        Some(5)
    });
    assert_eq!(took, Some(0));
    assert!(!called);
    let mut b = Backlog::default();
    let mut f = Fake::new(100);
    let late = Duration::from_millis(11);
    assert_eq!(
        b.send(b"late\n", |x| pace.write(late, x, |y| f.write(y))),
        (Some(5), 0)
    );
    assert!(f.out.is_empty());
    assert_eq!(b.bytes, b"late\n");
}

#[test]
fn a_terminal_takes_chunks_and_kmsg_whole_writes() {
    let record = vec![b'x'; 3 * CHUNK + 10];
    let mut sizes = Vec::new();
    let mut b = Backlog::default();
    let pace = Pace::unbounded(true);
    let took = b.send(&record, |x| {
        pace.write(Duration::ZERO, x, |y| {
            sizes.push(y.len());
            Some(y.len())
        })
    });
    assert_eq!(took, (Some(record.len()), 0));
    assert_eq!(sizes, [CHUNK, CHUNK, CHUNK, 10]);
    assert!(b.is_empty());
    sizes.clear();
    let pace = Pace::unbounded(false);
    b.send(&record, |x| {
        pace.write(Duration::ZERO, x, |y| {
            sizes.push(y.len());
            Some(y.len())
        })
    });
    assert_eq!(sizes, [record.len()]);
}

/// A console as slow as the boot test's under qemu: each byte written
/// costs the writer 20 µs, before the write returns.
const PER_BYTE: Duration = Duration::from_micros(20);

#[test]
fn a_slow_console_keeps_a_round_to_its_bound_and_loses_nothing() {
    // 40 records of 200 bytes in one round, as when every test service
    // starts and exits at once: written as they come, they cost the round
    // 160 ms, in which PID 1 reaps nothing.
    let records: Vec<Vec<u8>> = (0..40u8)
        .map(|i| {
            let mut r = vec![b'a' + i % 26; 199];
            r.push(b'\n');
            r
        })
        .collect();
    let mut now = Duration::from_secs(5);
    let mut b = Backlog::default();
    let mut f = Fake::new(usize::MAX / 2);
    let start = now;
    let pace = Pace::until(start + ROUND_WRITES, true);
    for r in &records {
        let mut write = |x: &[u8]| {
            pace.write(now, x, |y| {
                now += PER_BYTE * u32::try_from(y.len()).unwrap();
                f.write(y)
            })
        };
        assert_eq!(b.send(r, &mut write), (Some(r.len()), 0));
    }
    // The round ends its writes within the bound and one chunk's cost; the
    // rest waits, so the loop goes back to its wait and reaps.
    let spent = now - start;
    assert!(
        spent <= ROUND_WRITES + PER_BYTE * u32::try_from(CHUNK).unwrap(),
        "{spent:?}"
    );
    assert!(!b.is_empty());
    // Later rounds send the rest, in order, each within its bound.
    let mut rounds = 1;
    while !b.is_empty() {
        let begin = now;
        let pace = Pace::until(begin + ROUND_WRITES, true);
        let flushed = b.flush(&mut |x: &[u8]| {
            pace.write(now, x, |y| {
                now += PER_BYTE * u32::try_from(y.len()).unwrap();
                f.write(y)
            })
        });
        assert_eq!(flushed, Ok(()));
        assert!(now - begin <= ROUND_WRITES + PER_BYTE * u32::try_from(CHUNK).unwrap());
        rounds += 1;
        assert!(rounds < 20, "the backlog does not drain");
    }
    assert_eq!(f.out, records.concat());
    assert!(rounds >= 8, "{rounds} rounds for 160 ms of writes");
}

#[test]
fn kmsg_has_no_bound_so_no_two_records_are_joined_in_one_message() {
    // `/dev/kmsg` refuses a write over 1 KiB and never polls as writable,
    // so nothing may wait for it, however long the round has run.
    let start = Duration::from_secs(5);
    let late = start + 10 * ROUND_WRITES;
    let mut b = Backlog::default();
    let mut messages = Vec::new();
    for i in 0..10u8 {
        let mut record = vec![b'0' + i; 199];
        record.push(b'\n');
        let took = b.send(&record, |x| {
            Pace::round(start, false).write(late, x, |y| {
                messages.push(y.to_vec());
                (y.len() <= 1024).then_some(y.len())
            })
        });
        assert_eq!(took, (Some(200), 0));
        assert!(b.is_empty());
    }
    assert_eq!(messages.len(), 10);
    assert!(messages.iter().all(|m| m.len() == 200));
    // A terminal's round is over by then.
    let took = Pace::round(start, true).write(late, b"x\n", |y| Some(y.len()));
    assert_eq!(took, Some(0));
}
