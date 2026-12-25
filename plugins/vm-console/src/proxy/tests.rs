#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use super::*;

const A: &[u8] = b"alice";
const B: &[u8] = b"bob";

fn open(s: u8, which: Which) -> Vec<u8> {
    In::Open {
        session: [s; 16],
        which,
    }
    .encode()
}

fn data(s: u8, b: &[u8]) -> Vec<u8> {
    In::Data {
        session: [s; 16],
        bytes: b.to_vec(),
    }
    .encode()
}

/// A session opened by alice on web-1 and handed its console.
fn opened(p: &mut Proxy, s: u8, which: Which) {
    let a = p.input("web-1", Some(A), &open(s, which), 0);
    assert!(
        matches!(&a[..], [Action::Record(Record::Open { .. })]),
        "{a:?}"
    );
    assert!(matches!(&p.recorded(&[s; 16], 0)[..], [Action::Ask { .. }]));
    assert!(matches!(
        &p.console(&[s; 16], true, 0)[..],
        [Action::Publish {
            message: Out::Opened { .. },
            ..
        }]
    ));
}

#[test]
fn the_record_comes_before_the_console_and_the_console_before_bytes() {
    let mut p = Proxy::new("w-3");
    let a = p.input("web-1", Some(A), &open(1, Which::Serial), 10);
    assert_eq!(
        a,
        [Action::Record(Record::Open {
            session: [1; 16],
            machine: "w-3".into(),
            vm: "web-1".into(),
            which: Which::Serial,
            principal: A.to_vec(),
            at_ms: 10,
        })]
    );
    // No byte before the record is taken and the console handed over.
    assert!(p.input("web-1", Some(A), &data(1, b"x"), 11).is_empty());
    assert_eq!(
        p.recorded(&[1; 16], 0),
        [Action::Ask {
            session: [1; 16],
            vm: "web-1".into(),
            which: Which::Serial
        }]
    );
    assert!(p.input("web-1", Some(A), &data(1, b"x"), 12).is_empty());
    p.console(&[1; 16], true, 13);
    assert_eq!(
        p.input("web-1", Some(A), &data(1, b"ls\r"), 14),
        [Action::Write {
            session: [1; 16],
            bytes: b"ls\r".to_vec()
        }]
    );
    assert_eq!(
        p.output(&[1; 16], b"root@web-1".to_vec()),
        [Action::Publish {
            vm: "web-1".into(),
            message: Out::Data {
                session: [1; 16],
                bytes: b"root@web-1".to_vec()
            },
        }]
    );
}

#[test]
fn only_the_opener_reaches_its_session() {
    let mut p = Proxy::new("w");
    opened(&mut p, 1, Which::Screen);
    // Another principal, no principal, another VM's stream, a bad message.
    assert!(p.input("web-1", Some(B), &data(1, b"x"), 1).is_empty());
    assert!(p.input("web-1", None, &data(1, b"x"), 1).is_empty());
    assert!(p.input("web-1", Some(b""), &data(1, b"x"), 1).is_empty());
    assert!(p.input("web-2", Some(A), &data(1, b"x"), 1).is_empty());
    assert!(p.input("web-1", Some(A), &[2, 1, 2], 1).is_empty());
    assert!(
        p.input(
            "web-1",
            Some(B),
            &In::Close { session: [1; 16] }.encode(),
            1
        )
        .is_empty()
    );
    assert_eq!(p.len(), 1);
    // An open with no principal is not recorded, so never opened.
    assert!(
        p.input("web-1", None, &open(2, Which::Screen), 1)
            .is_empty()
    );
    // The same session id again changes nothing.
    assert!(
        p.input("web-1", Some(B), &open(1, Which::Screen), 1)
            .is_empty()
    );
}

#[test]
fn ends_record_the_close_before_closed() {
    let mut p = Proxy::new("w");
    opened(&mut p, 1, Which::Serial);
    let a = p.input(
        "web-1",
        Some(A),
        &In::Close { session: [1; 16] }.encode(),
        5,
    );
    assert_eq!(
        a,
        [
            Action::Drop {
                session: [1; 16],
                flush: true
            },
            Action::Record(Record::Close {
                session: [1; 16],
                machine: "w".into(),
                why: Ended::Closed,
                at_ms: 5
            }),
            Action::Publish {
                vm: "web-1".into(),
                message: Out::Closed {
                    session: [1; 16],
                    why: Ended::Closed
                },
            },
        ]
    );
    assert!(p.is_empty());
}

#[test]
fn one_serial_session_per_vm_and_many_screens() {
    let mut p = Proxy::new("w");
    opened(&mut p, 1, Which::Serial);
    assert_eq!(
        p.input("web-1", Some(B), &open(2, Which::Serial), 1),
        [Action::Publish {
            vm: "web-1".into(),
            message: Out::Closed {
                session: [2; 16],
                why: Ended::Busy
            },
        }]
    );
    opened(&mut p, 3, Which::Screen);
    opened(&mut p, 4, Which::Screen);
    let a = p.input("web-2", Some(A), &open(5, Which::Serial), 1);
    assert!(matches!(&a[..], [Action::Record(_)]));
}

#[test]
fn idle_moved_gone_and_failed() {
    let mut p = Proxy::new("w");
    opened(&mut p, 1, Which::Screen);
    opened(&mut p, 2, Which::Screen);
    p.input(
        "web-1",
        Some(A),
        &In::Alive { session: [2; 16] }.encode(),
        60_000,
    );
    let a = p.tick(IDLE_MS + 1);
    assert!(a.contains(&Action::Record(Record::Close {
        session: [1; 16],
        machine: "w".into(),
        why: Ended::Idle,
        at_ms: IDLE_MS + 1
    })));
    assert_eq!(p.len(), 1);
    assert!(p.tick(60_000 + IDLE_MS).is_empty());

    let a = p.vm_gone("web-1", 7);
    assert!(a.contains(&Action::Record(Record::Close {
        session: [2; 16],
        machine: "w".into(),
        why: Ended::Moved,
        at_ms: 7
    })));
    assert!(p.is_empty());

    opened(&mut p, 3, Which::Serial);
    let a = p.console_closed(&[3; 16], 8);
    assert!(a.contains(&Action::Record(Record::Close {
        session: [3; 16],
        machine: "w".into(),
        why: Ended::Gone,
        at_ms: 8
    })));

    // A record that is not taken, or a refused console, ends it as failed
    // with no descriptor to drop.
    p.input("web-1", Some(A), &open(4, Which::Serial), 9);
    let a = p.record_failed(&[4; 16], 9);
    assert!(!a.iter().any(|a| matches!(a, Action::Drop { .. })));
    assert!(a.contains(&Action::Publish {
        vm: "web-1".into(),
        message: Out::Closed {
            session: [4; 16],
            why: Ended::Failed
        },
    }));
    p.input("web-1", Some(A), &open(5, Which::Serial), 9);
    p.recorded(&[5; 16], 0);
    let a = p.console(&[5; 16], false, 9);
    assert!(a.contains(&Action::Record(Record::Close {
        session: [5; 16],
        machine: "w".into(),
        why: Ended::Failed,
        at_ms: 9
    })));
    assert!(p.is_empty());
}

#[test]
fn a_console_that_comes_after_its_session_ended_is_let_go() {
    let mut p = Proxy::new("w");
    p.input("web-1", Some(A), &open(1, Which::Screen), 0);
    p.recorded(&[1; 16], 0);
    p.vm_gone("web-1", 1);
    assert_eq!(
        p.console(&[1; 16], true, 2),
        [Action::Drop {
            session: [1; 16],
            flush: false
        }]
    );
    assert!(p.console(&[1; 16], false, 2).is_empty());
}

#[test]
fn restart_closes_what_was_left_open() {
    let p = Proxy::new("w");
    assert_eq!(
        p.restart(&[[1; 16]], 3),
        [Action::Record(Record::Close {
            session: [1; 16],
            machine: "w".into(),
            why: Ended::Restart,
            at_ms: 3
        })]
    );
}

#[test]
fn a_session_over_before_its_open_record_lands_closes_after_it() {
    let mut p = Proxy::new("w");
    p.input("web-1", Some(A), &open(1, Which::Serial), 0);
    // Closed, and the VM gone, while the record is on its way: nothing yet,
    // or the log would hold the close first.
    assert!(
        p.input(
            "web-1",
            Some(A),
            &In::Close { session: [1; 16] }.encode(),
            1
        )
        .is_empty()
    );
    assert!(p.vm_gone("web-1", 2).is_empty());
    assert!(p.tick(10 * IDLE_MS).is_empty());
    assert_eq!(
        p.recorded(&[1; 16], 3),
        [
            Action::Record(Record::Close {
                session: [1; 16],
                machine: "w".into(),
                why: Ended::Closed,
                at_ms: 3
            }),
            Action::Publish {
                vm: "web-1".into(),
                message: Out::Closed {
                    session: [1; 16],
                    why: Ended::Closed
                },
            },
        ]
    );
    assert!(p.is_empty());
}

#[test]
fn a_vm_has_a_bounded_number_of_sessions() {
    let mut p = Proxy::new("w");
    for s in 0..u8::try_from(MAX_SESSIONS).unwrap() {
        opened(&mut p, s, Which::Screen);
    }
    assert!(matches!(
        &p.input("web-1", Some(B), &open(99, Which::Screen), 1)[..],
        [Action::Publish {
            message: Out::Closed {
                why: Ended::Busy,
                ..
            },
            ..
        }]
    ));
    // Another VM's are its own.
    assert!(matches!(
        &p.input("web-2", Some(B), &open(99, Which::Screen), 1)[..],
        [Action::Record(_)]
    ));
}
