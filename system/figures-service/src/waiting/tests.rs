use std::time::Duration;

use super::*;

fn report(span_ms: u64) -> Report {
    Report {
        machine: "core-2".to_owned(),
        boot: "b".to_owned(),
        span_ms,
        ..Report::default()
    }
}

fn first(waiting: &mut Waiting, now: Instant) -> Option<(u64, u64, u64)> {
    let refused = |why| panic!("{why}");
    let (number, raw) = waiting.first(now, refused)?;
    let report = Report::read(&raw).unwrap();
    Some((number, report.span_ms, report.ago_ms))
}

#[test]
fn a_minute_without_felix() {
    let start = Instant::now();
    let at = |s: u64| start + Duration::from_secs(s);
    let mut waiting = Waiting::default();
    for n in 1..=8 {
        waiting.push(at(n * 10), report(n));
    }
    assert_eq!(waiting.len(), 6);
    // Each says how long ago it was when it is sent, and not when it was made.
    assert_eq!(first(&mut waiting, at(81)), Some((2, 3, 51_000)));
    assert_eq!(first(&mut waiting, at(82)), Some((2, 3, 52_000)));
    waiting.sent(2);
    assert_eq!(first(&mut waiting, at(82)), Some((3, 4, 42_000)));
    // Too old by now, all but the last.
    assert_eq!(first(&mut waiting, at(140)), Some((7, 8, 60_000)));
    waiting.sent(7);
    waiting.sent(7);
    assert!(waiting.is_empty());
    assert_eq!(first(&mut waiting, at(140)), None);
}

/// The report that is being sent makes room for a newer one. That it was sent
/// must take no other away.
#[test]
fn a_report_that_left_while_it_was_sent() {
    let now = Instant::now();
    let mut waiting = Waiting::default();
    waiting.push(now, report(1));
    let (number, ..) = first(&mut waiting, now).unwrap();
    for n in 2..=7 {
        waiting.push(now, report(n));
    }
    waiting.sent(number);
    assert_eq!(waiting.len(), 6);
}

#[test]
fn one_that_cannot_be_written_stops_none() {
    let now = Instant::now();
    let mut waiting = Waiting::default();
    // The machine slept for an hour.
    waiting.push(now, report(3_600_000));
    waiting.push(now, report(10_000));
    let mut refused = Vec::new();
    let (number, _) = waiting.first(now, |why| refused.push(why)).unwrap();
    assert_eq!((number, refused), (1, vec![Refused::Span]));
}
