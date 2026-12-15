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
